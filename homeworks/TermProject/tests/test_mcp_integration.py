"""Integration tests: start the real MCP servers through the custom client.

No LLM is involved. The tests call tools through the same MCP sessions and
tool bridge the agent uses. Tests marked ``network`` reach the public
threat intel APIs; skip them with ``pytest -m "not network"``.
"""

import asyncio
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "client"))

import soc_agent  # noqa: E402


async def with_client(fn, tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_OUTPUT_DIR", str(tmp_path))
    client = soc_agent.SocClient(None, 8799)
    await client.connect()
    try:
        return await fn(client)
    finally:
        await client.close()


async def call(client, name, **args):
    server, _ = client.tools[name]
    res = await client.sessions[server].call_tool(name, args)
    text = "\n".join(c.text for c in res.content if c.type == "text")
    return res.isError, text


def test_servers_tools_and_annotations(tmp_path, monkeypatch):
    async def body(client):
        assert set(client.sessions) == {"logtriage", "threatintel", "responder"}
        gated = {n for n, (_, t) in client.tools.items() if client.needs_approval(t)}
        assert gated == {"generate_blocklist", "generate_sshd_hardening", "write_incident_report"}
        prompts = await client.sessions["logtriage"].list_prompts()
        assert "triage_log" in [p.name for p in prompts.prompts]

    asyncio.run(with_client(body, tmp_path, monkeypatch))


def test_log_server_confines_paths(tmp_path, monkeypatch):
    async def body(client):
        err, text = await call(client, "analyze_log", path="/etc/passwd")
        assert err and "allowed log roots" in text
        err, text = await call(client, "analyze_log", path="../../../../etc/passwd")
        assert err
        err, text = await call(client, "analyze_log", path="auth.log")
        assert not err and json.loads(text)["findings"][0]["severity"] == "critical"

    asyncio.run(with_client(body, tmp_path, monkeypatch))


def test_approval_gate_blocks_on_no(tmp_path, monkeypatch):
    async def body(client):
        monkeypatch.setattr("builtins.input", lambda _prompt="": "n")
        tool = next(t for t in client.langchain_tools() if t.name == "generate_blocklist")
        out = await tool.ainvoke({"targets": ["221.1.195.6"], "reason": "test"})
        assert "DENIED" in out
        assert not (tmp_path / "blocklists").exists()

        monkeypatch.setattr("builtins.input", lambda _prompt="": "y")
        out = json.loads(await tool.ainvoke({"targets": ["221.1.195.6", "10.0.0.1"], "reason": "test"}))
        assert Path(out["saved"]).is_file() and out["blocked"] == ["221.1.195.6"]
        assert out["rejected"][0]["target"] == "10.0.0.1"

    asyncio.run(with_client(body, tmp_path, monkeypatch))


@pytest.mark.network
def test_threatintel_over_http(tmp_path, monkeypatch):
    async def body(client):
        err, text = await call(client, "bulk_lookup_ips", ips=["185.220.101.1", "10.0.0.15", "not-an-ip"])
        assert not err
        rows = {r["ip"]: r for r in json.loads(text)["results"]}
        assert rows["185.220.101.1"]["verdict"] == "malicious"
        assert rows["10.0.0.15"]["verdict"] == "internal"
        err, text = await call(client, "prioritize_cves", cves=["CVE-2021-44228"])
        assert json.loads(text)["cves"][0]["in_cisa_kev"] is True
        err, text = await call(client, "verify_crawler", ip="66.249.66.1")
        assert json.loads(text)["known_crawler"] is True

    asyncio.run(with_client(body, tmp_path, monkeypatch))
