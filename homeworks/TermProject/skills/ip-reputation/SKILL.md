---
name: ip-reputation
description: Use this skill to interpret threat-intelligence results for an IP address - GreyNoise, Shodan InternetDB, AlienVault OTX and AbuseIPDB output from lookup_ip or bulk_lookup_ips - or when the user asks whether an IP is malicious, a scanner, Tor, or a legitimate service. Explains what each source means, how the risk score is built, and the common false-positive traps.
---

# IP Reputation

## What each source tells you

| Source | Field | Meaning |
|---|---|---|
| GreyNoise | `classification: malicious` | Seen mass-scanning or attacking the internet. Strong, but it means *opportunistic*, not *targeted*. |
| GreyNoise | `classification: benign` / `riot: true` | Known business or crawler (Google, Shodan, Censys, CDNs). Strong evidence **against** blocking. |
| GreyNoise | `not_observed` | Not scanning broadly. Absence of evidence: a targeted attacker looks like this too. |
| InternetDB | `tags` | `tor`, `vpn`, `proxy` = anonymized source; `c2`, `malware`, `compromised` = infected host. |
| InternetDB | `vulns`, `ports` | What the *attacker's* host exposes. Many vulns usually mean a compromised device (bot) relaying attacks. |
| OTX | `pulse_count`, `top_tags`, `malware_families` | Community reports. **Noisy**: popular IPs (Googlebot is in 50 pulses) appear in honeypot dumps. Read the pulse names and tags, not just the count. |
| AbuseIPDB | `abuse_confidence` (0-100) | Crowd-sourced abuse reports in 90 days. >= 75 is strong. Only present when `ABUSEIPDB_API_KEY` is set. |

## Score and verdict (computed by the server)

- GreyNoise malicious +40, scanning-but-unclassified +10
- AbuseIPDB confidence x 0.4 (max +40)
- OTX pulses x 5 (max +30)
- InternetDB c2/malware/compromised/botnet tag +25, tor/proxy/vpn +10
- `malicious` >= 60, `suspicious` 30-59, `benign` when GreyNoise says
  benign/RIOT (unless the score still reaches 60), otherwise `unknown`.

The full text is available as the MCP resource `intel://scoring`.

## How to reason

1. **Two independent sources beat one.** Agreement between GreyNoise and
   OTX/AbuseIPDB is high confidence. One OTX listing alone is low confidence.
2. **Local evidence outranks reputation.** An IP with `unknown` reputation
   that brute-forced SSH *on this host* is still an attacker: it may be
   targeted, or new infrastructure. Use reputation to raise confidence, never
   to excuse behaviour you saw in the logs.
3. **Known-good plus a signature hit is usually a false positive.** For
   example, Googlebot follows links that other people planted (an SQLi-looking
   search URL). Confirm with `verify_crawler`: if `known_crawler` is true, do not
   block, and say why. If the PTR record does not confirm, the user agent is
   fake: treat it as an attacker impersonating a crawler.
4. **Tor/VPN sources** cannot be attributed. Blocking the exit node is fine
   short-term, but the actor can switch exits immediately. Say so.
5. **Missing sources lower the ceiling.** A source with `enabled: false` (switched off with
   `SOC_DISABLED_SOURCES`, or AbuseIPDB without a key) contributes nothing, so
   fewer IPs reach `malicious`. Say which sources were used, and lean on local evidence
   and `verify_crawler`. Do not read "suspicious" as "safe".
6. Report errors honestly: if a source shows `error` (such as rate limiting),
   say that the source was unavailable rather than treating it as clean.
