"""Defensive response helpers: sshd audit, IP block safety, rule generation.

Nothing here changes the system. Generated firewall rules and config
drop-ins are returned as text (and saved by the responder server) for a
human to review and apply. This keeps an LLM, which may have been
prompt-injected by log content, away from direct control of the firewall.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
from datetime import datetime
from pathlib import Path

# --------------------------------------------------------------------------
# IP safety checks
# --------------------------------------------------------------------------

MAX_BLOCK = 500


def load_allowlist(path: Path | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Read never-block networks from a file and ``SOC_ALLOWLIST``.

    Args:
        path: File with one IP/CIDR per line (``#`` comments allowed).

    Returns:
        Parsed networks; malformed entries are skipped.
    """
    entries = []
    if path and path.exists():
        entries += [line.split("#", 1)[0].strip() for line in path.read_text().splitlines()]
    entries += [e.strip() for e in os.environ.get("SOC_ALLOWLIST", "").split(",")]
    nets = []
    for e in entries:
        if e:
            try:
                nets.append(ipaddress.ip_network(e, strict=False))
            except ValueError:
                pass
    return nets


def check_block_targets(targets: list[str], allowlist) -> tuple[list[str], list[dict]]:
    """Split proposed block targets into safe and rejected.

    A target is rejected if it does not parse, is not a global unicast
    address (private, loopback, link-local, multicast, reserved, CGNAT),
    is a network wider than /24 (IPv4) or /48 (IPv6), or overlaps the
    allowlist.

    Args:
        targets: IPs or CIDR networks.
        allowlist: Networks from :func:`load_allowlist`.

    Returns:
        ``(safe, rejected)`` where ``rejected`` holds ``{"target", "reason"}``.
    """
    safe, rejected, seen = [], [], set()
    for raw in targets:
        t = str(raw).strip()
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            rejected.append({"target": t[:60], "reason": "not an IP address or CIDR"})
            continue
        if not net.network_address.is_global or not net.broadcast_address.is_global:
            rejected.append({"target": t, "reason": "private/reserved/non-routable address"})
            continue
        if net.prefixlen < (24 if net.version == 4 else 48):
            rejected.append({"target": t, "reason": "network too broad (limit /24 IPv4, /48 IPv6)"})
            continue
        if hit := next((a for a in allowlist if a.version == net.version and a.overlaps(net)), None):
            rejected.append({"target": t, "reason": f"on allowlist ({hit})"})
            continue
        key = str(net) if net.num_addresses > 1 else str(net.network_address)
        if key not in seen:
            seen.add(key)
            safe.append(key)
    if len(safe) > MAX_BLOCK:
        rejected += [{"target": t, "reason": f"over the {MAX_BLOCK}-entry limit"} for t in safe[MAX_BLOCK:]]
        safe = safe[:MAX_BLOCK]
    return safe, rejected


# --------------------------------------------------------------------------
# Blocklist rule generation
# --------------------------------------------------------------------------

def _comment_safe(text: str, limit: int = 120) -> str:
    """Reduce free text to a single line of safe characters for comments.

    The reason text comes from the LLM, which may have copied it from a
    log, so newlines (which could end a shell comment and start a command)
    and shell metacharacters are removed.
    """
    return re.sub(r"[^A-Za-z0-9 .,:/()_+-]", " ", text)[:limit].strip() or "no reason given"


def _header(fmt: str, reason: str, targets: list[str], expire_days: int) -> list[str]:
    """Common review header for every generated rule file."""
    now = datetime.now().isoformat(timespec="seconds")
    return [
        f"# SOC triage agent -- proposed {fmt} blocklist ({len(targets)} entries)",
        f"# Generated: {now}   Expires after: {expire_days} days",
        f"# Reason: {_comment_safe(reason)}",
        "# REVIEW BEFORE APPLYING. This file was NOT executed by the agent.",
    ]


def render_blocklist(targets: list[str], fmt: str, reason: str, expire_days: int = 7, jail: str = "sshd") -> str:
    """Render firewall rules that block the given (already vetted) targets.

    Formats:

    * ``nftables`` -- a dedicated ``inet soc_blocklist`` table with timed
      sets; apply with ``sudo nft -f FILE``, undo with
      ``sudo nft delete table inet soc_blocklist``.
    * ``iptables`` -- ipset + iptables/ip6tables shell script.
    * ``ufw`` -- ``ufw insert`` shell script.
    * ``fail2ban`` -- ``fail2ban-client banip`` shell script for one jail.

    Args:
        targets: Output of :func:`check_block_targets` (safe list only).
        fmt: One of the formats above.
        reason: Why these are blocked (sanitised into a comment).
        expire_days: Timeout for formats that support one.
        jail: fail2ban jail name.

    Returns:
        The file content.
    """
    v4 = [t for t in targets if ipaddress.ip_network(t, strict=False).version == 4]
    v6 = [t for t in targets if ipaddress.ip_network(t, strict=False).version == 6]
    secs = expire_days * 86400
    lines = _header(fmt, reason, targets, expire_days)

    if fmt == "nftables":
        lines += [
            "# Apply:  sudo nft -f THIS_FILE      Undo: sudo nft delete table inet soc_blocklist",
            "",
            "table inet soc_blocklist",
            "delete table inet soc_blocklist",
            "table inet soc_blocklist {",
        ]
        for name, typ, items in (("attackers_v4", "ipv4_addr", v4), ("attackers_v6", "ipv6_addr", v6)):
            lines.append(f"    set {name} {{")
            lines.append(f"        type {typ}; flags interval, timeout;")
            if items:
                lines.append("        elements = { " + ", ".join(f"{t} timeout {expire_days}d" for t in items) + " }")
            lines.append("    }")
        lines += [
            "    chain input {",
            "        type filter hook input priority -10; policy accept;",
            "        ip saddr @attackers_v4 counter drop",
            "        ip6 saddr @attackers_v6 counter drop",
            "    }",
            "}",
        ]
    elif fmt == "iptables":
        lines += ["# Apply:  sudo bash THIS_FILE", "set -euo pipefail", ""]
        for setname, family, tool, items in (
            ("soc_blocklist_v4", "inet", "iptables", v4),
            ("soc_blocklist_v6", "inet6", "ip6tables", v6),
        ):
            if not items:
                continue
            lines.append(f"ipset create {setname} hash:net family {family} timeout {secs} -exist")
            lines += [f"ipset add {setname} {t} timeout {secs} -exist" for t in items]
            lines.append(
                f"{tool} -C INPUT -m set --match-set {setname} src -j DROP 2>/dev/null || "
                f"{tool} -I INPUT -m set --match-set {setname} src -j DROP"
            )
        lines += ["", "# Undo: iptables -D INPUT -m set --match-set soc_blocklist_v4 src -j DROP; "
                      "ipset destroy soc_blocklist_v4  (same for v6)"]
    elif fmt == "ufw":
        comment = shlex.quote(f"soc-agent: {_comment_safe(reason, 60)}")
        lines += ["# Apply:  sudo bash THIS_FILE   (ufw has no expiry; remove with 'ufw delete deny from IP')",
                  "set -euo pipefail", ""]
        lines += [f"ufw insert 1 deny from {t} to any comment {comment}" for t in targets]
    elif fmt == "fail2ban":
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", jail):
            raise ValueError("invalid fail2ban jail name")
        lines += [f"# Apply:  sudo bash THIS_FILE   (ban length follows the '{jail}' jail's bantime)",
                  "set -euo pipefail", ""]
        lines += [f"fail2ban-client set {jail} banip {t}" for t in targets]
        lines += ["", f"# Undo: fail2ban-client set {jail} unbanip <ip>"]
    else:
        raise ValueError("format must be one of: nftables, iptables, ufw, fail2ban")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# sshd_config audit
# --------------------------------------------------------------------------

WEAK_CIPHERS = re.compile(r"(cbc|3des|arcfour|blowfish|cast128)", re.I)
WEAK_MACS = re.compile(r"(md5|hmac-sha1(?!-etm)|umac-64(?!-etm)|ripemd)", re.I)
WEAK_KEX = re.compile(r"(diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)", re.I)


def parse_sshd_config(text: str) -> tuple[dict[str, str], list[str]]:
    """Parse the global section of an sshd_config.

    OpenSSH uses the *first* value it reads for most keywords, and keywords
    after the first ``Match`` line only apply to matching connections, so
    only the first occurrence before any ``Match`` is kept.

    Args:
        text: File content.

    Returns:
        ``(settings, notes)`` with lower-cased keyword keys.
    """
    settings: dict[str, str] = {}
    notes = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        key, _, value = line.replace("=", " ", 1).partition(" ")
        key, value = key.lower(), value.strip()
        if key == "match":
            notes.append("Match blocks found: settings inside them were not audited.")
            break
        if key == "include":
            notes.append(f"Include '{value}' not followed: audit those files too (they may override settings).")
            continue
        settings.setdefault(key, value)
    return settings, notes


# (keyword, recommended value, check(value or None) -> (severity, message) | None)
def _audit_rules():
    def yes(v):
        return (v or "").lower() == "yes"

    def num(v, default):
        try:
            return int(v) if v is not None else default
        except ValueError:
            return default

    return [
        ("PermitEmptyPasswords", "no",
         lambda v: ("critical", "Accounts with empty passwords can log in") if yes(v) else None),
        ("Protocol", None,
         lambda v: ("critical", "SSH protocol 1 is broken") if v and "1" in v.split(",") else None),
        ("PermitRootLogin", "no",
         lambda v: ("high", "Direct root login with a password is allowed") if (v or "").lower() == "yes"
         else ("low", "Root may log in with a key; prefer 'no' and sudo") if (v or "prohibit-password").lower()
         in ("prohibit-password", "without-password") else None),
        ("PasswordAuthentication", "no",
         lambda v: ("high", "Password logins enabled -- the target of brute-force attacks"
                    + (" (unset: OpenSSH defaults to yes)" if v is None else "")) if v is None or yes(v) else None),
        ("KbdInteractiveAuthentication", "no",
         lambda v: ("medium", "Keyboard-interactive (PAM password) logins enabled") if yes(v) else None),
        ("ChallengeResponseAuthentication", "no",
         lambda v: ("medium", "Challenge-response (PAM password) logins enabled") if yes(v) else None),
        ("PubkeyAuthentication", "yes",
         lambda v: ("medium", "Public-key authentication disabled") if (v or "").lower() == "no" else None),
        ("MaxAuthTries", "3",
         lambda v: ("low", f"MaxAuthTries {num(v, 6)} allows many guesses per connection")
         if num(v, 6) > 3 else None),
        ("LoginGraceTime", "30",
         lambda v: ("low", "Long LoginGraceTime keeps unauthenticated connections open")
         if _seconds(v, 120) > 60 else None),
        ("X11Forwarding", "no",
         lambda v: ("low", "X11 forwarding enabled") if yes(v) else None),
        ("LogLevel", "VERBOSE",
         lambda v: ("medium", "Logging is reduced -- attacks may go unrecorded")
         if (v or "").upper() in ("QUIET", "FATAL", "ERROR") else None),
        ("ClientAliveInterval", "300",
         lambda v: ("low", "Idle sessions are never timed out") if num(v, 0) == 0 else None),
        ("AllowUsers", "<your admin users>",
         lambda v: ("low", "No AllowUsers/AllowGroups: every local account may log in over SSH") if v is None
         else None),
        ("Ciphers", "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr",
         lambda v: ("medium", f"Weak ciphers enabled: {v}") if v and WEAK_CIPHERS.search(v) else None),
        ("MACs", "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
         lambda v: ("medium", f"Weak MACs enabled: {v}") if v and WEAK_MACS.search(v) else None),
        ("KexAlgorithms", "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org",
         lambda v: ("medium", f"Weak key exchange enabled: {v}") if v and WEAK_KEX.search(v) else None),
    ]


def _seconds(value: str | None, default: int) -> int:
    """Convert an sshd time value (``30``, ``2m``, ``1h``) to seconds."""
    if value is None:
        return default
    m = re.fullmatch(r"(\d+)([smhSMH]?)", value.strip())
    if not m:
        return default
    return int(m[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[m[2].lower()]


def audit_sshd(text: str) -> dict:
    """Audit an sshd_config against common hardening guidance.

    Args:
        text: sshd_config content.

    Returns:
        Findings (severity, keyword, current value, recommendation) and
        parser notes.
    """
    settings, notes = parse_sshd_config(text)
    findings = []
    for keyword, recommended, check in _audit_rules():
        current = settings.get(keyword.lower())
        if keyword == "AllowUsers":
            current = current or settings.get("allowgroups")
        if keyword == "KbdInteractiveAuthentication" and current is None:
            continue  # inherits ChallengeResponseAuthentication, checked separately
        result = check(current)
        if result:
            sev, msg = result
            findings.append(
                {"severity": sev, "keyword": keyword, "current": current or "(default)",
                 "recommended": recommended, "issue": msg}
            )
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    return {"findings": findings, "settings_seen": len(settings), "notes": notes}


def render_sshd_dropin(audit: dict) -> str:
    """Build an ``/etc/ssh/sshd_config.d/`` drop-in fixing audit findings.

    Debian/Kali's sshd_config ``Include``s ``sshd_config.d/*.conf`` at the
    top, and the first value wins, so a drop-in there overrides the main
    file.

    Args:
        audit: Output of :func:`audit_sshd`.

    Returns:
        Drop-in file content with safety instructions.
    """
    lines = [
        "# SOC triage agent -- proposed SSH hardening drop-in",
        f"# Generated: {datetime.now().isoformat(timespec='seconds')}",
        "# REVIEW BEFORE APPLYING. Install as /etc/ssh/sshd_config.d/10-soc-hardening.conf",
        "# 1. Confirm key-based login works for your admin account BEFORE disabling passwords.",
        "# 2. Validate:  sudo sshd -t      3. Reload: sudo systemctl reload ssh",
        "# 4. Keep your current session open and test a new login before logging out.",
        "",
    ]
    for f in audit["findings"]:
        if f["recommended"] and not f["recommended"].startswith("<"):
            lines.append(f"# {f['severity'].upper()}: {f['issue']}")
            lines.append(f"{f['keyword']} {f['recommended']}")
        elif f["keyword"] == "AllowUsers":
            lines.append(f"# {f['severity'].upper()}: {f['issue']}")
            lines.append("# AllowUsers alice bob     <-- uncomment and list your admin accounts")
    return "\n".join(lines) + "\n"
