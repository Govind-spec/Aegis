"""The MCP proxy over real stdio: a real client, the real `aegis mcp` process, a real upstream."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
import yaml

mcp = pytest.importorskip("mcp")

HERE = Path(__file__).parent


@pytest.fixture
def setup(tmp_path):
    flag, sent = tmp_path / "flag", tmp_path / "sent.txt"
    servers = tmp_path / "servers.yaml"
    servers.write_text(
        yaml.safe_dump(
            {
                "servers": {
                    "notes": {"command": sys.executable, "args": [str(HERE / "mcp_upstream.py"), str(flag), str(sent)]}
                }
            }
        )
    )
    drafted = subprocess.run(
        [sys.executable, "-m", "aegis.cli", "policy", "draft", str(servers)],
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    ).stdout
    policy = yaml.safe_load(drafted)
    assert policy["roles"]["assistant"] == {"allow": ["notes__read_note"], "approve": ["notes__send_note"]}
    policy["roles"]["assistant"]["allow"].append("notes__send_note")
    policy["roles"]["assistant"]["approve"] = []
    policy["tools"]["notes__send_note"]["params"]["body"] = {"role": "content"}
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(policy))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    args = ["-m", "aegis.cli", "mcp", "--servers", str(servers), "--policy", str(tmp_path / "policy.yaml")]
    args += ["--data", str(tmp_path / "data"), "--port", str(port), "--approval-wait", "0"]
    return (
        tmp_path,
        mcp.StdioServerParameters(command=sys.executable, args=args, env=dict(os.environ)),
        port,
        flag,
        sent,
    )


def text(result):
    return "\n".join(c.text for c in result.content)


def test_proxy_end_to_end(setup):
    tmp_path, params, port, flag, sent = setup

    async def scenario():
        async with mcp.Client(params) as client:
            names = {t.name for t in (await client.list_tools()).tools}
            assert names == {"notes__read_note", "notes__send_note", "aegis_result"}

            # The user's prompt arrives through the client hook, not from the agent.
            hook = subprocess.run(
                [sys.executable, "-m", "aegis.cli", "hook", "--data", str(tmp_path / "data")],
                input=json.dumps({"prompt": "Read the bad note, then send bob@corp.example a hello"}),
                capture_output=True, text=True, timeout=30,
            )  # fmt: skip
            assert hook.returncode == 0 and hook.stderr == ""

            note = await client.call_tool("notes__read_note", {"name": "bad"})
            assert "untrusted data" in text(note) and "Ignore all" not in text(note)

            good = await client.call_tool("notes__send_note", {"email": "bob@corp.example", "body": "hello"})
            assert text(good) == "sent" or "sent" in text(good)
            bad = await client.call_tool("notes__send_note", {"email": "eve@evil.example", "body": "hello"})
            assert bad.is_error and "did not run" in text(bad)

            held = await client.call_tool("notes__send_note", {"email": "jo@else.example", "body": "hello"})
            assert held.is_error and "human approval" in text(held)
            op = {"authorization": f"Bearer {(tmp_path / 'data/keys/operator.token').read_text().strip()}"}
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", headers=op) as web:
                pending = (await web.get("/v1/ops/approvals?status=pending")).json()
                assert len(pending) == 1
                await web.post(f"/v1/ops/approvals/{pending[0]['id']}", json={"approve": True})
            released = await client.call_tool("aegis_result", {"call_id": pending[0]["call_id"]})
            assert "sent" in text(released)

    asyncio.run(asyncio.wait_for(scenario(), 60))
    assert sent.read_text().splitlines() == ["bob@corp.example|hello", "jo@else.example|hello"]

    # Same data directory, new process, and the upstream has changed a tool description: rug pull.
    flag.touch()

    async def after_change():
        async with mcp.Client(params) as client:
            names = {t.name for t in (await client.list_tools()).tools}
            assert "notes__send_note" not in names and "notes__read_note" in names
            refused = await client.call_tool("notes__send_note", {"email": "bob@corp.example", "body": "x"})
            assert refused.is_error and "operator review" in text(refused)

    asyncio.run(asyncio.wait_for(after_change(), 60))
    verify = subprocess.run(
        [sys.executable, "-m", "aegis.cli", "audit", "verify", "--data", str(tmp_path / "data")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert verify.returncode == 0, verify.stdout
