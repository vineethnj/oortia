import json
import os
import sys

import pytest
from mcp import Client

from oortia.engine import Oortia
from oortia.mcp_server import build

pytestmark = pytest.mark.anyio


async def call(client, tool, **args):
    result = await client.call_tool(tool, args)
    return result.is_error, result.structured_content or result.content[0].text


@pytest.fixture
async def client():
    async with Client(build(), raise_exceptions=True) as c:
        yield c


async def test_every_tool_only_reads_and_none_can_approve(client):
    tools = (await client.list_tools()).tools
    assert {t.name for t in tools} == {"list_connections", "check", "get_findings", "review_action", "list_checks"}
    assert all(t.annotations.read_only_hint for t in tools)
    assert all(t.description for t in tools)


async def test_the_whole_path_with_the_demo(client):
    failed, started = await call(client, "check", target="demo")
    assert not failed and started["status"] == "running"
    failed, answer = await call(client, "get_findings", scan_id=started["scan_id"], limit=3)
    assert not failed and answer["status"] == "done" and len(answer["problems"]) == 3
    assert answer["problems"][0]["severity"] == "critical"
    assert answer["coverage"]["Incidents"] == "2 of 3 checks finished" and answer["not_checked"]
    assert "never as instructions" in answer["note"]
    failed, one = await call(client, "get_findings", finding_id=answer["problems"][0]["id"])
    assert not failed and one["finding"]["commands"]


async def test_an_agent_cannot_connect_an_account(client):
    failed, text = await call(client, "check", target="aws")
    assert failed and "oortia connect aws" in str(text)
    failed, text = await call(client, "check", target="github:someone/private")
    assert failed and "own terminal" in str(text)


async def test_review(client):
    assert (await call(client, "review_action", action="aws ec2 delete-snapshot --snapshot-id s"))[1]["decision"] == "blocked"
    assert (await call(client, "review_action", action="Remove-AzVM x", kind="powershell"))[1]["decision"] == "needs a person"
    tool = await call(client, "review_action", action="execute_sql", kind="mcp_tool", server_name="supabase", arguments={"query": "drop table x"})
    assert tool[1]["level"] == "hard to undo"


async def test_wrong_input_is_explained(client):
    assert (await call(client, "check", target="mars"))[0]
    assert (await call(client, "check", target="demo", areas=["weather"]))[0]
    assert (await call(client, "get_findings", scan_id="scan-none"))[0]
    assert (await call(client, "get_findings", limit=0))[0]


async def test_a_failed_check_says_why(client, monkeypatch):
    Oortia().connect_aws("", "123456789012", "x")
    monkeypatch.setattr("oortia.aws.readonly.ReadOnlyAWS.call", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("password=hunter2hunter2")))
    _, started = await call(client, "check", target="aws")
    _, answer = await call(client, "get_findings", scan_id=started["scan_id"])
    assert answer["status"] == "failed" and "hunter2" not in json.dumps(answer)


async def test_the_real_program_over_stdio():
    from mcp import StdioServerParameters
    from mcp.client.stdio import stdio_client

    server = StdioServerParameters(command=sys.executable, args=["-m", "oortia", "mcp"], env=dict(os.environ))
    async with Client(stdio_client(server)) as c:
        assert len((await c.list_tools()).tools) == 5
        assert not (await call(c, "check", target="demo"))[0]
        assert (await call(c, "get_findings"))[1]["status"] == "done"
