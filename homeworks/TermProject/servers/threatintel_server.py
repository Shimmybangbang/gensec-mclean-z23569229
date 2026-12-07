"""Threat-intelligence MCP server (streamable HTTP or stdio).

Enriches IP addresses with GreyNoise, Shodan InternetDB, AlienVault OTX and
(with a key) AbuseIPDB, and prioritises CVEs with CISA KEV and FIRST EPSS.
See ``intel.py`` for the sources and the scoring model.

Run as a network service (the client starts it this way by default)::

    uv run servers/threatintel_server.py --http --port 8765

or over stdio::

    uv run servers/threatintel_server.py

The HTTP transport binds to 127.0.0.1 only. Optional keys are read from the
environment: ``GREYNOISE_API_KEY``, ``OTX_API_KEY``, ``ABUSEIPDB_API_KEY``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from mcp.server.fastmcp import Context, FastMCP
from mcp.types import ToolAnnotations

sys.path.insert(0, str(Path(__file__).resolve().parent))
import intel  # noqa: E402

LOOKUP = ToolAnnotations(readOnlyHint=True, openWorldHint=True)


@asynccontextmanager
async def lifespan(_server: FastMCP):
    """Share one HTTP connection pool across all tool calls."""
    async with intel.make_client() as client:
        yield {"http": client}


mcp = FastMCP(
    "threatintel",
    instructions=(
        "IP reputation (GreyNoise, Shodan InternetDB, AlienVault OTX, AbuseIPDB) and CVE "
        "prioritisation (CISA KEV, FIRST EPSS). Private IPs are never sent to external services."
    ),
    lifespan=lifespan,
)


def _http(ctx: Context):
    """Get the shared HTTP client from the server lifespan."""
    return ctx.request_context.lifespan_context["http"]


@mcp.tool(annotations=LOOKUP)
async def lookup_ip(ip: str, ctx: Context) -> dict:
    """Full threat-intel report for one IP from every enabled source.

    Args:
        ip: IPv4 or IPv6 address.

    Returns:
        risk score (0-100), verdict (malicious / suspicious / benign /
        unknown / internal), the reasons, and each source's details:
        GreyNoise classification, InternetDB ports/tags/CVEs, OTX pulses,
        tags and malware families, AbuseIPDB confidence.
    """
    return await intel.enrich_ip(_http(ctx), ip)


@mcp.tool(annotations=LOOKUP)
async def bulk_lookup_ips(ips: list[str], ctx: Context) -> dict:
    """Enrich up to 25 IPs at once and rank them by risk.

    Use this after log analysis. Returns a compact row per IP; call
    lookup_ip for the full details of an interesting one.

    Args:
        ips: IPv4/IPv6 addresses (duplicates removed, max 25).

    Returns:
        Rows sorted by score with verdict, reasons, GreyNoise name, open
        ports, InternetDB tags and OTX pulse count, plus invalid inputs.
    """
    unique, invalid = [], []
    for ip in ips:
        try:
            s = str(intel.validate_ip(ip))
            if s not in unique:
                unique.append(s)
        except ValueError as e:
            invalid.append(str(e))
    if len(unique) > 25:
        raise ValueError("At most 25 IPs per call; split the list.")
    sem = asyncio.Semaphore(4)
    client = _http(ctx)

    done = 0

    async def one(ip):
        nonlocal done
        async with sem:
            r = await intel.enrich_ip(client, ip)
            done += 1
            await ctx.report_progress(done, len(unique))
            return r

    results = await asyncio.gather(*(one(ip) for ip in unique))
    rows = []
    for r in results:
        rows.append(
            {
                "ip": r["ip"],
                "score": r["score"],
                "verdict": r["verdict"],
                "reasons": r["reasons"],
                "greynoise": (r.get("greynoise") or {}).get("classification"),
                "greynoise_name": (r.get("greynoise") or {}).get("name"),
                "ports": (r.get("shodan_internetdb") or {}).get("ports"),
                "tags": (r.get("shodan_internetdb") or {}).get("tags"),
                "otx_pulses": (r.get("otx") or {}).get("pulse_count"),
                "abuse_confidence": (r.get("abuseipdb") or {}).get("abuse_confidence"),
                "errors": [f"{k}: {v['error']}" for k, v in r.items() if isinstance(v, dict) and "error" in v],
            }
        )
    rows.sort(key=lambda r: -r["score"])
    return {"results": rows, "invalid": invalid, "sources": intel.sources_status()}


@mcp.tool(annotations=LOOKUP)
async def prioritize_cves(cves: list[str], ctx: Context) -> dict:
    """Rank CVEs by real-world exploitation: CISA KEV membership + EPSS.

    Args:
        cves: CVE IDs such as CVE-2021-44228 (max 100).

    Returns:
        Per CVE: priority (P1 = in CISA KEV ... P4 = low EPSS), KEV
        details (date added, due date, ransomware use, required action) and
        EPSS probability/percentile, most urgent first.
    """
    return {"cves": await intel.prioritize_cves(_http(ctx), cves)}


CRAWLER_DOMAINS = (".googlebot.com", ".google.com", ".googleusercontent.com", ".search.msn.com",
                   ".crawl.yahoo.net", ".applebot.apple.com", ".crawl.baidu.com", ".yandex.com")


@mcp.tool(annotations=LOOKUP)
async def verify_crawler(ip: str) -> dict:
    """Forward-confirmed reverse DNS check, e.g. to verify a claimed Googlebot.

    Looks up the PTR name of the IP, then resolves that name forward and
    checks it maps back to the same IP. User agents are trivially faked;
    this check is not.

    Args:
        ip: IPv4/IPv6 address claiming to be a search engine crawler.

    Returns:
        PTR hostname, whether forward DNS confirms it, and whether it is a
        known search-engine crawler domain.
    """
    addr = str(intel.validate_ip(ip))
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await loop.run_in_executor(None, socket.gethostbyaddr, addr)
    except OSError:
        return {"ip": addr, "ptr": None, "confirmed": False, "known_crawler": False}
    try:
        infos = await loop.run_in_executor(None, socket.getaddrinfo, host, None)
        forward = {i[4][0] for i in infos}
    except OSError:
        forward = set()
    confirmed = addr in forward
    return {
        "ip": addr,
        "ptr": host,
        "confirmed": confirmed,
        "known_crawler": confirmed and host.lower().endswith(CRAWLER_DOMAINS),
    }


@mcp.resource("intel://sources")
def sources() -> str:
    """Which intelligence sources are enabled and keyed."""
    return json.dumps(intel.sources_status(), indent=2)


@mcp.resource("intel://scoring")
def scoring() -> str:
    """How the IP risk score and verdict are computed."""
    return intel.score_ip.__doc__ or ""


def main() -> None:
    """Parse arguments and run over stdio or streamable HTTP."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--http", action="store_true", help="serve streamable HTTP instead of stdio")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    if args.http:
        mcp.settings.host = "127.0.0.1"
        mcp.settings.port = args.port
        mcp.settings.log_level = "WARNING"
        mcp.run(transport="streamable-http")
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
