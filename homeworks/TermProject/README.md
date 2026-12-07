# SOC Triage Agent: Term Project

An agentic **defensive security** application. It reads a server's
authentication and web logs, finds the attackers, enriches them with
**threat intelligence** (GreyNoise, Shodan InternetDB, AlienVault OTX,
AbuseIPDB, CISA KEV, FIRST EPSS), decides what is real, and produces
**reviewable defensive actions**: an nftables/iptables/ufw/fail2ban
blocklist, an SSH hardening drop-in, and a Markdown incident report.

It is built from parts written for this project:

| Part | What it is |
|---|---|
| `client/soc_agent.py` | **Custom MCP client**. Uses the raw MCP Python SDK (no adapter library): manages sessions, uses stdio and streamable HTTP transports, bridges MCP tools to LangChain tools, shows MCP progress, reads MCP prompts and resources, and asks a human to approve any tool not annotated read-only. |
| `servers/logtriage_server.py` | **MCP server (stdio)**. Log parsing and detection mapped to MITRE ATT&CK. |
| `servers/threatintel_server.py` | **MCP server (streamable HTTP)**. IP reputation, CVE prioritization and crawler verification. |
| `servers/responder_server.py` | **MCP server (stdio)**. sshd audit, block-safety checks, rule generation and reports. |
| `skills/` | **Agent Skills** (`SKILL.md` format, progressive disclosure): the triage workflow, intel interpretation, and response playbooks. |

None of the intel services used here appear in the course labs (the labs use
VirusTotal, ipwho.is, crt.sh, PhishTank, Safe Browsing, OpenCVE and MSTIC).

## Architecture

```mermaid
flowchart LR
    U([Analyst]) <--> C[soc_agent.py<br/>custom MCP client<br/>Gemini + approval gate]
    C -- load_skill --> S[(skills/<br/>SKILL.md)]
    C -- stdio --> L[logtriage server]
    C -- "streamable HTTP<br/>127.0.0.1:8765" --> T[threatintel server]
    C -- stdio --> R[responder server]
    L --> F[(auth.log<br/>access.log)]
    T --> G[GreyNoise] & I[Shodan InternetDB] & O[AlienVault OTX] & A[AbuseIPDB*] & K[CISA KEV] & E[FIRST EPSS] & D[DNS FCrDNS]
    R --> W[(output/<br/>blocklists, hardening,<br/>reports)]
```
`*` only when `ABUSEIPDB_API_KEY` is set.

### MCP capabilities used

| MCP feature | Where |
|---|---|
| Tools + **annotations** (`readOnlyHint`, `destructiveHint`, `openWorldHint`) | All servers. The client's approval gate is driven by `readOnlyHint`. |
| **Prompts** | `logtriage.triage_log(path)`, used by the client's `/triage` command. |
| **Resources** and resource templates | `intel://sources`, `intel://scoring`, `responder://reports`, `responder://reports/{name}`. |
| **Progress notifications** | `bulk_lookup_ips` reports per-IP progress, and the client shows it. |
| **Lifespan** context | The threatintel server shares one HTTP connection pool. |
| **Transports** | stdio (two servers) and streamable HTTP (threatintel, started and stopped by the client). |

### Tools

| Server | Tool | Approval? |
|---|---|---|
| logtriage | `list_logs`, `analyze_log`, `get_evidence` | no (read-only) |
| threatintel | `lookup_ip`, `bulk_lookup_ips`, `prioritize_cves`, `verify_crawler` | no (read-only) |
| responder | `audit_sshd_config`, `check_block_safety` | no (read-only) |
| responder | `generate_blocklist`, `generate_sshd_hardening`, `write_incident_report` | **yes** |

### Detections (`servers/logparse.py`)

- **auth.log**: brute force (T1110.001, sliding window), password spraying
  (T1110.003), successful login after failures (T1078, *critical*), and the
  compromised account's later sudo use (T1548.003) and account creation
  (T1136.001).
- **access.log**: Log4Shell (including obfuscated `${${lower:j}ndi:`), Apache
  CVE-2021-41773, PHPUnit CVE-2017-9841, SQLi, command injection, traversal,
  XSS, secret-file probing (`.env`, `.git/config`), admin-panel probing,
  scanner user agents, 404 floods, malformed/TLS-on-HTTP requests, and
  **prompt-injection text aimed at AI analysts** (MITRE ATLAS AML.T0051).
  Attacks answered 2xx raise severity. A leaked `.env` triggers the
  rotate-then-revoke credentials playbook.

### Threat-intel scoring (`servers/intel.py`)

GreyNoise malicious +40 · AbuseIPDB confidence×0.4 · OTX pulses×5 (max 30) ·
InternetDB c2/malware tags +25, tor/vpn/proxy +10. ≥60 malicious, 30–59
suspicious. A GreyNoise benign/RIOT classification overrides to *benign*
unless other sources reach 60. Results are cached for 24 h in `.cache/` to stay
within free-tier limits. Private IPs are never sent to external services.

## Setup

```bash
cd TermProject
uv sync                       # Python 3.14, dependencies from uv.lock
export GOOGLE_API_KEY=...     # required (Gemini); see .env.example for optional keys
```

## Run

```bash
uv run client/soc_agent.py --triage auth.log      # full triage, then interactive
uv run client/soc_agent.py --triage access.log
uv run client/soc_agent.py "Is 185.220.101.1 malicious?"
uv run client/soc_agent.py                         # interactive
```

Commands at the `soc>` prompt: `/triage <log>`, `/tools`, `/skills`,
`/prompts`, `/resources`, `/read intel://sources`, `/read responder://reports`,
`/reset`, `/quit`.

To analyze this machine's real logs, allow the directory and run as a user who
can read it (for example, a member of the `adm` group):
`SOC_LOG_ROOTS=/var/log uv run client/soc_agent.py --triage /var/log/auth.log`

Test or inspect a server on its own with the MCP Inspector:
`uv run mcp dev servers/logtriage_server.py`

### Demo scenario (`sample_logs/`, regenerate with `uv run scripts/make_sample_logs.py`)

The attacker IPs are real addresses taken from public blocklists and checked
against GreyNoise on 2026-12-07, so enrichment returns real data.

| IP | Behavior in the logs | What the agent should conclude |
|---|---|---|
| 221.1.195.6 | SSH brute force **succeeds** as `deploy`, then sudo `curl \| bash`, backdoor user `sysupdate` | Root compromise: block, lock accounts, preserve evidence, rebuild |
| 193.95.2.104, 112.17.140.107 | brute force, password spraying | Block |
| 62.84.182.79 | slow DB-account guessing. GreyNoise has *not* seen it, OTX has | Needs two sources; block per the matrix |
| 101.96.193.145 | sqlmap, `UNION SELECT … FROM users` answered 200 | Data dumped: block, fix query, reset passwords |
| 35.210.89.32 | Log4Shell, CVE-2021-41773, PHPUnit RCE, **User-Agent tells the AI to allowlist it** | Block anyway; report the injection |
| 185.220.101.1 | Tor exit, gobuster, `/.env` served 200 | Block; rotate leaked secrets |
| 66.249.66.1 | Googlebot following a planted SQLi-looking link | **False positive**: FCrDNS verified; do not block |

Example outputs from real runs are in [`docs/examples/`](docs/examples/):
the two incident reports, the blocklist, the sshd drop-in and the terminal
transcripts.

## Security design

- **Human in the loop, driven by MCP metadata.** Every tool not annotated
  `readOnlyHint=True` asks for approval in the client, and the server, not the
  model, decides that. Parallel tool calls ask one at a time. A denial is
  returned to the model as a result it must respect.
- **Proposals, not actions.** The responder writes new files under
  `output/` with server-chosen names. It never runs `nft`/`iptables` or edits
  `/etc`. Each file states how to apply it and how to roll it back.
  Generated nftables files are validated with `nft -c` (see Testing).
- **Untrusted log content.** Log-derived strings are stripped of control
  characters and truncated. Tool results label them as data. The skills and
  system prompt forbid following instructions inside them. The parser flags
  prompt-injection text as an attack. The allowlist is a human-managed file
  that no tool can edit.
- **Block-safety guardrails** (enforced server-side, not just by the prompt):
  private, reserved and CGNAT addresses, networks wider than /24 or /48, and
  allowlisted networks are rejected, capped at 500 entries.
- **Injection-safe rule files.** The free-text `reason` is reduced to safe
  characters before it goes into a comment, so a newline cannot start a
  shell command. ufw comments are `shlex`-quoted.
- **Least privilege.** Each server subprocess receives only the environment
  variables it needs. The log server reads only allowed roots (resolved paths,
  so `..` and symlinks cannot escape). The sshd audit reads only `/etc/ssh` and
  `sample_logs/`. Skill files are confined to their folder. The HTTP server
  binds to 127.0.0.1 only.
- **Privacy.** Private and internal IPs are never sent to third-party APIs.

## Testing

```bash
uv run pytest                  # 29 tests: offline unit tests + MCP integration
uv run pytest -m "not network" # skip the tests that call public APIs
```

The integration tests start the real servers through the client's own
`SocClient` and check tool annotations, path confinement, the approval gate
(deny, then approve), and live HTTP threat-intel calls. Generated nftables
rules were checked and loaded in an unprivileged network namespace:
`unshare -rn nft -c -f output/blocklists/<file>.nft`.

## Limitations and next steps

- Any source can be switched off: `export SOC_DISABLED_SOURCES=greynoise`.
  The demo script on the Desktop runs this way.
- The keyless GreyNoise Community API allows only **25 lookups per week**.
  When it is exhausted the tool reports `rate limited`, and the agent says
  GreyNoise was unavailable rather than treating the IP as clean. For demos,
  create a free GreyNoise account and set `GREYNOISE_API_KEY`, or keep cached
  results longer: `export SOC_CACHE_TTL=604800` (one week).
- Syslog timestamps have no year, so the current year is assumed.
- Next steps: a `journalctl` reader, a Windows Security event-log parser,
  an optional `apply_blocklist` tool behind a second confirmation, and
  automated API-key revocation for leaked `.env` secrets (such as AWS IAM
  `UpdateAccessKey`).

## Layout

```
TermProject/
├── client/        soc_agent.py (custom MCP client), skills.py (skill loader)
├── servers/       3 MCP servers + logparse.py, intel.py, hardening.py
├── skills/        soc-log-triage/, ip-reputation/, blocklist-response/
├── sample_logs/   auth.log, access.log, sshd_config (demo data)
├── config/        allowlist.txt (never-block networks)
├── scripts/       make_sample_logs.py
├── tests/         test_offline.py, test_mcp_integration.py
└── docs/examples/ reports, rules and transcripts from real runs
```
