"""Threat intelligence source clients, caching and IP risk scoring.

Sources (none of them used in the course labs):

=================  =========================================  ==================
Source             What it tells us                           Key
=================  =========================================  ==================
GreyNoise          Is the IP mass-scanning the internet?      optional
                   malicious/benign, RIOT (known business
                   service such as Google or Cloudflare)
Shodan InternetDB  Open ports, hostnames, tags (tor, c2,      none
                   vpn, compromised), known CVEs
AlienVault OTX     Community "pulses" listing the IP, tags,   optional
                   malware families, ATT&CK IDs
AbuseIPDB          Abuse confidence 0-100, report count,      required (skipped
                   ISP, usage type, Tor flag                  without one)
CISA KEV           Is a CVE known to be exploited in the      none
                   wild? Ransomware use, federal due date
FIRST EPSS         Probability a CVE is exploited in the      none
                   next 30 days
=================  =========================================  ==================

Responses are cached on disk (24 h by default) to respect free-tier rate
limits; errors are never cached.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import tempfile
import time
from pathlib import Path

import httpx

USER_AGENT = "soc-triage-agent/0.1 (term project)"
CACHE_DIR = Path(os.environ.get("SOC_CACHE_DIR", Path(__file__).resolve().parent.parent / ".cache"))
CACHE_TTL = int(os.environ.get("SOC_CACHE_TTL", 24 * 3600))
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class JsonCache:
    """A tiny JSON-file cache with per-entry expiry.

    Args:
        name: File name inside :data:`CACHE_DIR`.
        ttl: Seconds an entry stays valid.
    """

    def __init__(self, name: str, ttl: int = CACHE_TTL):
        self.path = CACHE_DIR / name
        self.ttl = ttl
        try:
            self.data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            self.data = {}

    def get(self, key: str):
        """Return a cached value, or ``None`` if missing or expired."""
        entry = self.data.get(key)
        if entry and time.time() - entry["t"] < self.ttl:
            return entry["v"]
        return None

    def set(self, key: str, value) -> None:
        """Store a value and write the cache file atomically."""
        self.data[key] = {"t": time.time(), "v": value}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
        with os.fdopen(fd, "w") as fh:
            json.dump(self.data, fh)
        os.replace(tmp, self.path)


_cache = JsonCache("intel_cache.json")


def disabled(source: str) -> bool:
    """True if a source is switched off in ``SOC_DISABLED_SOURCES`` (comma-separated)."""
    return source in {x.strip().lower() for x in os.environ.get("SOC_DISABLED_SOURCES", "").split(",")}


def validate_ip(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP address, raising ``ValueError`` with a clear message."""
    try:
        return ipaddress.ip_address(ip.strip())
    except ValueError:
        raise ValueError(f"'{ip}' is not a valid IP address") from None


def sources_status() -> dict:
    """Describe which sources are enabled and whether they use a key."""
    return {
        "greynoise": {"enabled": not disabled("greynoise"), "keyed": bool(os.environ.get("GREYNOISE_API_KEY"))},
        "shodan_internetdb": {"enabled": not disabled("internetdb"), "keyed": False},
        "otx": {"enabled": not disabled("otx"), "keyed": bool(os.environ.get("OTX_API_KEY"))},
        "abuseipdb": {
            "enabled": bool(os.environ.get("ABUSEIPDB_API_KEY")),
            "keyed": bool(os.environ.get("ABUSEIPDB_API_KEY")),
            "how_to_enable": "export ABUSEIPDB_API_KEY=... (free at abuseipdb.com/register)",
        },
        "cisa_kev": {"enabled": True, "keyed": False},
        "first_epss": {"enabled": True, "keyed": False},
    }


async def _get_json(client: httpx.AsyncClient, url: str, ok404: bool = False, **kw) -> dict:
    """GET a JSON document, turning HTTP problems into ``{"error": ...}``.

    Args:
        client: Shared HTTP client.
        url: URL to fetch.
        ok404: Treat 404 as a valid "no data" answer (GreyNoise, InternetDB).
        **kw: Extra arguments for ``client.get``.

    Returns:
        The decoded JSON, ``{"not_found": True, ...}`` for an accepted 404,
        or ``{"error": ...}``.
    """
    try:
        r = await client.get(url, **kw)
    except httpx.HTTPError as exc:
        return {"error": f"{type(exc).__name__}: {exc}"}
    if r.status_code == 404 and ok404:
        try:
            body = r.json()
        except ValueError:
            body = {}
        return {"not_found": True, **(body if isinstance(body, dict) else {})}
    if r.status_code == 429:
        return {"error": "rate limited (HTTP 429) -- try again later or add an API key"}
    if r.status_code >= 400:
        return {"error": f"HTTP {r.status_code}: {r.text[:200]}"}
    try:
        return r.json()
    except ValueError:
        return {"error": "response was not JSON"}


async def _cached(source: str, key: str, fetch) -> dict:
    """Return a cached source result, or fetch and cache it (if no error)."""
    ck = f"{source}:{key}"
    if (hit := _cache.get(ck)) is not None:
        return {**hit, "cached": True}
    result = await fetch()
    if "error" not in result:
        _cache.set(ck, result)
    return result


async def greynoise(client: httpx.AsyncClient, ip: str) -> dict:
    """Query the GreyNoise Community API for one IP."""
    if disabled("greynoise"):
        return {"enabled": False}

    async def fetch():
        headers = {"key": k} if (k := os.environ.get("GREYNOISE_API_KEY")) else {}
        d = await _get_json(client, f"https://api.greynoise.io/v3/community/{ip}", ok404=True, headers=headers)
        if "error" in d:
            return d
        return {
            "noise": bool(d.get("noise")),
            "riot": bool(d.get("riot")),
            "classification": d.get("classification", "not_observed" if d.get("not_found") else None),
            "name": d.get("name"),
            "last_seen": d.get("last_seen"),
            "link": d.get("link"),
        }

    return await _cached("greynoise", ip, fetch)


async def internetdb(client: httpx.AsyncClient, ip: str) -> dict:
    """Query Shodan InternetDB (free, keyless) for one IP."""
    if disabled("internetdb"):
        return {"enabled": False}

    async def fetch():
        d = await _get_json(client, f"https://internetdb.shodan.io/{ip}", ok404=True)
        if "error" in d:
            return d
        return {
            "ports": d.get("ports", []),
            "hostnames": d.get("hostnames", [])[:5],
            "tags": d.get("tags", []),
            "vulns": d.get("vulns", [])[:15],
            "vuln_count": len(d.get("vulns", [])),
            "cpes": d.get("cpes", [])[:5],
        }

    return await _cached("internetdb", ip, fetch)


async def otx(client: httpx.AsyncClient, ip: str) -> dict:
    """Query AlienVault OTX for one IP and summarise its pulses."""
    if disabled("otx"):
        return {"enabled": False}

    async def fetch():
        kind = "IPv6" if ":" in ip else "IPv4"
        headers = {"X-OTX-API-KEY": k} if (k := os.environ.get("OTX_API_KEY")) else {}
        d = await _get_json(
            client, f"https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general", headers=headers
        )
        if "error" in d:
            return d
        info = d.get("pulse_info", {}) or {}
        pulses = info.get("pulses", []) or []
        tags, families, attack_ids, adversaries = {}, set(), set(), set()
        for p in pulses[:25]:
            for t in p.get("tags", []) or []:
                tags[t.lower()] = tags.get(t.lower(), 0) + 1
            for f in p.get("malware_families", []) or []:
                families.add(f.get("display_name") if isinstance(f, dict) else str(f))
            for a in p.get("attack_ids", []) or []:
                attack_ids.add(a.get("display_name") if isinstance(a, dict) else str(a))
            if p.get("adversary"):
                adversaries.add(p["adversary"])
        return {
            "pulse_count": info.get("count", len(pulses)),
            "recent_pulses": [
                {"name": p.get("name", "")[:100], "created": (p.get("created") or "")[:10]} for p in pulses[:5]
            ],
            "top_tags": [t for t, _ in sorted(tags.items(), key=lambda kv: -kv[1])[:10]],
            "malware_families": sorted(f for f in families if f)[:10],
            "attack_ids": sorted(attack_ids)[:10],
            "adversaries": sorted(adversaries)[:5],
            "country": d.get("country_name"),
            "asn": d.get("asn"),
        }

    return await _cached("otx", ip, fetch)


async def abuseipdb(client: httpx.AsyncClient, ip: str) -> dict:
    """Query AbuseIPDB for one IP (only when ``ABUSEIPDB_API_KEY`` is set)."""
    key = os.environ.get("ABUSEIPDB_API_KEY")
    if not key or disabled("abuseipdb"):
        return {"enabled": False}

    async def fetch():
        d = await _get_json(
            client,
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
        )
        if "error" in d:
            return d
        data = d.get("data", {})
        return {
            "abuse_confidence": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "distinct_reporters": data.get("numDistinctUsers"),
            "last_reported": data.get("lastReportedAt"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "usage_type": data.get("usageType"),
            "is_tor": data.get("isTor"),
            "is_whitelisted": data.get("isWhitelisted"),
        }

    return await _cached("abuseipdb", ip, fetch)


BAD_INTERNETDB_TAGS = {"c2", "malware", "compromised", "botnet"}
ANON_INTERNETDB_TAGS = {"tor", "proxy", "vpn"}


def score_ip(gn: dict, idb: dict, otx_d: dict, abuse: dict) -> dict:
    """Combine source results into a 0-100 risk score and a verdict.

    Scoring (documented for analysts in the ``ip-reputation`` skill):

    * GreyNoise ``malicious`` +40; scanning but unclassified +10.
    * AbuseIPDB confidence x 0.4 (max +40).
    * OTX pulses x 5 (max +30).
    * InternetDB tag c2/malware/compromised/botnet +25; tor/proxy/vpn +10.
    * GreyNoise ``benign`` or RIOT is a known-good service: the verdict is
      ``benign`` unless the score still reaches 60 from other sources.

    Verdicts: ``malicious`` (>=60), ``suspicious`` (30-59), ``benign``
    (known-good), otherwise ``unknown``.

    Args:
        gn: GreyNoise summary.
        idb: InternetDB summary.
        otx_d: OTX summary.
        abuse: AbuseIPDB summary.

    Returns:
        ``{"score", "verdict", "reasons"}``.
    """
    score, reasons = 0, []
    if gn.get("classification") == "malicious":
        score += 40
        reasons.append("GreyNoise: malicious mass-scanner")
    elif gn.get("noise") and gn.get("classification") != "benign":
        score += 10
        reasons.append("GreyNoise: scanning the internet (unclassified)")
    if (conf := abuse.get("abuse_confidence")) is not None:
        score += min(40, round(conf * 0.4))
        if conf:
            reasons.append(f"AbuseIPDB: {conf}% confidence, {abuse.get('total_reports')} reports")
    if pulses := otx_d.get("pulse_count") or 0:
        score += min(30, pulses * 5)
        reasons.append(f"OTX: listed in {pulses} pulses")
    tags = {t.lower() for t in idb.get("tags", [])}
    if bad := tags & BAD_INTERNETDB_TAGS:
        score += 25
        reasons.append(f"InternetDB tags: {', '.join(sorted(bad))}")
    if anon := tags & ANON_INTERNETDB_TAGS:
        score += 10
        reasons.append(f"Anonymising infrastructure: {', '.join(sorted(anon))}")
    score = min(score, 100)

    known_good = gn.get("classification") == "benign" or gn.get("riot")
    if score >= 60:
        verdict = "malicious"
    elif known_good:
        verdict = "benign"
        reasons.insert(0, f"GreyNoise: known-good {'RIOT service' if gn.get('riot') else 'benign actor'}"
                          f"{' (' + gn['name'] + ')' if gn.get('name') and gn['name'] != 'unknown' else ''}")
    elif score >= 30:
        verdict = "suspicious"
    else:
        verdict = "unknown"
    if not reasons:
        reasons.append("No source has reported this IP")
    return {"score": score, "verdict": verdict, "reasons": reasons}


async def enrich_ip(client: httpx.AsyncClient, ip: str) -> dict:
    """Look an IP up in every enabled source and score it.

    Args:
        client: Shared HTTP client.
        ip: IPv4/IPv6 address.

    Returns:
        Per-source results plus ``score``/``verdict``/``reasons``. Internal
        (non-global) addresses are not sent to any external service.
    """
    addr = validate_ip(ip)
    ip = str(addr)
    if not addr.is_global:
        return {"ip": ip, "verdict": "internal", "score": 0,
                "reasons": ["Private/reserved address -- not sent to external services"]}
    gn, idb, otx_d, abuse = await asyncio.gather(
        greynoise(client, ip), internetdb(client, ip), otx(client, ip), abuseipdb(client, ip)
    )
    return {
        "ip": ip,
        **score_ip(gn, idb, otx_d, abuse),
        "greynoise": gn,
        "shodan_internetdb": idb,
        "otx": otx_d,
        "abuseipdb": abuse,
    }


def make_client() -> httpx.AsyncClient:
    """Create the shared HTTP client used by every source."""
    return httpx.AsyncClient(timeout=30, headers={"User-Agent": USER_AGENT}, follow_redirects=True)


# --------------------------------------------------------------------------
# Vulnerability prioritisation: CISA KEV + FIRST EPSS
# --------------------------------------------------------------------------

_kev_lock = asyncio.Lock()
_kev_index: dict[str, dict] | None = None


async def kev_index(client: httpx.AsyncClient) -> dict[str, dict]:
    """Load the CISA KEV catalog (cached on disk for a day) keyed by CVE."""
    global _kev_index
    async with _kev_lock:
        if _kev_index is not None:
            return _kev_index
        path = CACHE_DIR / "kev.json"
        data = None
        if path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL:
            data = json.loads(path.read_text())
        else:
            d = await _get_json(client, KEV_URL)
            if "error" not in d:
                data = d
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(d))
            elif path.exists():  # stale copy beats nothing
                data = json.loads(path.read_text())
        if data is None:
            raise RuntimeError("CISA KEV catalog unavailable")
        _kev_index = {v["cveID"]: v for v in data.get("vulnerabilities", [])}
        return _kev_index


async def epss_scores(client: httpx.AsyncClient, cves: list[str]) -> dict[str, dict]:
    """Fetch EPSS score and percentile for up to 100 CVEs in one call."""
    d = await _get_json(client, EPSS_URL, params={"cve": ",".join(cves)})
    if "error" in d:
        return {c: {"error": d["error"]} for c in cves}
    return {
        row["cve"]: {"epss": float(row["epss"]), "percentile": float(row["percentile"]), "date": row.get("date")}
        for row in d.get("data", [])
    }


def priority(kev: dict | None, epss: dict | None) -> str:
    """Turn KEV membership and EPSS into a patch priority label."""
    if kev:
        return "P1 - known exploited (CISA KEV): patch/mitigate now"
    e = (epss or {}).get("epss")
    p = (epss or {}).get("percentile")
    if e is None:
        return "unknown - no EPSS data"
    if e >= 0.5 or (p or 0) >= 0.95:
        return "P2 - high exploit likelihood: patch this week"
    if e >= 0.1:
        return "P3 - moderate: patch in normal cycle"
    return "P4 - low: routine"


async def prioritize_cves(client: httpx.AsyncClient, cves: list[str]) -> list[dict]:
    """Rank CVEs by KEV status and EPSS.

    Args:
        client: Shared HTTP client.
        cves: CVE IDs (validated and de-duplicated; at most 100).

    Returns:
        One record per CVE, most urgent first.
    """
    ids = []
    for c in cves:
        c = c.strip().upper()
        if not CVE_RE.match(c):
            raise ValueError(f"'{c}' is not a CVE ID (CVE-YYYY-NNNN)")
        if c not in ids:
            ids.append(c)
    if not ids or len(ids) > 100:
        raise ValueError("give between 1 and 100 CVE IDs")
    kev, epss = await asyncio.gather(kev_index(client), epss_scores(client, ids))
    out = []
    for c in ids:
        k = kev.get(c)
        out.append(
            {
                "cve": c,
                "priority": priority(k, epss.get(c)),
                "in_cisa_kev": bool(k),
                "kev": {
                    "name": k.get("vulnerabilityName"),
                    "vendor_product": f"{k.get('vendorProject')} {k.get('product')}",
                    "date_added": k.get("dateAdded"),
                    "due_date": k.get("dueDate"),
                    "ransomware_use": k.get("knownRansomwareCampaignUse"),
                    "required_action": (k.get("requiredAction") or "")[:300],
                } if k else None,
                "epss": epss.get(c),
            }
        )
    out.sort(key=lambda r: (r["priority"][:2], -((r["epss"] or {}).get("epss") or 0)))
    return out
