"""Defensive-response MCP server (stdio).

Turns triage results into reviewable defensive actions:

* ``audit_sshd_config`` -- grade an sshd_config (read-only).
* ``check_block_safety`` -- vet IPs before blocking (read-only).
* ``generate_blocklist`` -- write nftables/iptables/ufw/fail2ban rules.
* ``generate_sshd_hardening`` -- write a hardening drop-in for sshd.
* ``write_incident_report`` -- save a Markdown incident report.

The three ``generate``/``write`` tools are annotated ``readOnlyHint=False``
so the client asks a human before running them. They only write new files
under ``output/``, with names chosen by the server. They never run
firewall commands or modify system configuration: applying a proposal is
a human decision.

Never-block networks are read from ``config/allowlist.txt`` and
``SOC_ALLOWLIST`` (comma-separated CIDRs).
"""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hardening  # noqa: E402

PROJECT = Path(__file__).resolve().parent.parent
OUTPUT = Path(os.environ.get("SOC_OUTPUT_DIR", PROJECT / "output")).resolve()
ALLOWLIST_FILE = PROJECT / "config" / "allowlist.txt"
SSHD_ALLOWED = [PROJECT / "sample_logs", Path("/etc/ssh")]

READ_ONLY = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
WRITES_FILE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
EXTENSIONS = {"nftables": "nft", "iptables": "sh", "ufw": "sh", "fail2ban": "sh"}

mcp = FastMCP(
    "responder",
    instructions=(
        "Produces reviewable defensive actions (firewall blocklists, SSH hardening, incident reports) "
        "as files under output/. It never applies changes to the system."
    ),
)


def _stamp() -> str:
    """Timestamp for generated file names."""
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _save(subdir: str, name: str, content: str) -> Path:
    """Write a new file under ``output/<subdir>/`` without overwriting."""
    folder = OUTPUT / subdir
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    n = 1
    while path.exists():
        path = folder / f"{path.stem}-{n}{path.suffix}"
        n += 1
    path.write_text(content)
    return path


def _sshd_path(path: str) -> Path:
    """Confine sshd_config reads to /etc/ssh and the sample directory."""
    real = (PROJECT / path if not Path(path).is_absolute() else Path(path)).resolve()
    if not any(real.is_relative_to(r.resolve()) for r in SSHD_ALLOWED) or not real.is_file():
        raise ValueError(f"'{path}' must be an existing file under /etc/ssh or sample_logs/")
    return real


@mcp.tool(annotations=READ_ONLY)
def audit_sshd_config(path: str = "/etc/ssh/sshd_config") -> dict:
    """Audit an OpenSSH server config against hardening best practice.

    Checks password/root/empty-password logins, MaxAuthTries,
    LoginGraceTime, X11 forwarding, log level, idle timeout, AllowUsers and
    weak ciphers/MACs/key exchange.

    Args:
        path: sshd_config path (under /etc/ssh or sample_logs/).

    Returns:
        Findings by severity with current and recommended values.
    """
    file = _sshd_path(path)
    return {"file": str(file), **hardening.audit_sshd(file.read_text(errors="replace"))}


@mcp.tool(annotations=READ_ONLY)
def check_block_safety(targets: list[str]) -> dict:
    """Check which IPs/CIDRs are safe to block before proposing a blocklist.

    Rejects private/reserved addresses, networks wider than /24 (v4) or /48
    (v6), and anything on the allowlist (config/allowlist.txt).

    Args:
        targets: IPs or CIDRs.

    Returns:
        ``safe`` targets and ``rejected`` ones with reasons.
    """
    safe, rejected = hardening.check_block_targets(targets, hardening.load_allowlist(ALLOWLIST_FILE))
    return {"safe": safe, "rejected": rejected}


@mcp.tool(annotations=WRITES_FILE)
def generate_blocklist(targets: list[str], reason: str, format: str = "nftables", expire_days: int = 7) -> dict:
    """Write proposed firewall rules blocking attacker IPs (not applied).

    Unsafe targets (see check_block_safety) are dropped automatically.

    Args:
        targets: Attacker IPs/CIDRs that the evidence supports blocking.
        reason: One-line justification (e.g. "SSH brute force + GreyNoise malicious").
        format: "nftables" (default), "iptables", "ufw" or "fail2ban".
        expire_days: Block lifetime, 1-90 days (nftables/iptables).

    Returns:
        The saved file path, its content, and any rejected targets.
    """
    if format not in EXTENSIONS:
        raise ValueError("format must be nftables, iptables, ufw or fail2ban")
    safe, rejected = hardening.check_block_targets(targets, hardening.load_allowlist(ALLOWLIST_FILE))
    if not safe:
        return {"saved": None, "rejected": rejected, "message": "Nothing safe to block."}
    content = hardening.render_blocklist(safe, format, reason, expire_days=max(1, min(expire_days, 90)))
    path = _save("blocklists", f"blocklist-{_stamp()}.{EXTENSIONS[format]}", content)
    return {"saved": str(path), "blocked": safe, "rejected": rejected, "content": content}


@mcp.tool(annotations=WRITES_FILE)
def generate_sshd_hardening(path: str = "/etc/ssh/sshd_config") -> dict:
    """Write a proposed sshd_config.d drop-in fixing the audit findings (not applied).

    Args:
        path: sshd_config to audit (under /etc/ssh or sample_logs/).

    Returns:
        The saved drop-in path and content.
    """
    file = _sshd_path(path)
    audit = hardening.audit_sshd(file.read_text(errors="replace"))
    if not audit["findings"]:
        return {"saved": None, "message": "No findings; nothing to change."}
    content = hardening.render_sshd_dropin(audit)
    saved = _save("hardening", f"10-soc-hardening-{_stamp()}.conf", content)
    return {"saved": str(saved), "content": content, "findings_fixed": len(audit["findings"])}


@mcp.tool(annotations=WRITES_FILE)
def write_incident_report(title: str, markdown: str) -> dict:
    """Save an incident report (Markdown) under output/reports/.

    Args:
        title: Short report title.
        markdown: Report body: summary, timeline, IOCs (defanged), ATT&CK
            techniques, intel verdicts, actions taken/proposed.

    Returns:
        The saved path.
    """
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:50] or "incident"
    header = f"# {title.strip()[:120]}\n\n_Generated by the SOC triage agent on {datetime.now():%Y-%m-%d %H:%M}_\n\n"
    path = _save("reports", f"{_stamp()}-{slug}.md", header + markdown)
    return {"saved": str(path), "bytes": path.stat().st_size}


@mcp.resource("responder://reports")
def list_reports() -> str:
    """Names of saved incident reports, newest first."""
    folder = OUTPUT / "reports"
    names = sorted((p.name for p in folder.glob("*.md")), reverse=True) if folder.exists() else []
    return "\n".join(names) or "(no reports yet)"


@mcp.resource("responder://reports/{name}")
def read_report(name: str) -> str:
    """One saved incident report."""
    path = (OUTPUT / "reports" / name).resolve()
    if not path.is_relative_to(OUTPUT / "reports") or not path.is_file():
        raise ValueError(f"no report named {name}")
    return path.read_text()


if __name__ == "__main__":
    mcp.run(transport="stdio")
