"""One address for a team: nobody gets in without a key, and checks run on a timer."""

import re
import socket
import sqlite3
import threading
import time

import httpx2 as httpx
import pytest

from oortia import cli, team
from oortia.engine import Oortia
from oortia.here import here
from oortia.redact import redact

pytestmark = pytest.mark.anyio
SAY = {"Accept": "application/json, text/event-stream"}


@pytest.fixture
def engine():
    return Oortia()


@pytest.fixture
async def web(engine):
    app = team.application(engine)
    async with app.inside.router.lifespan_context(app.inside):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://oortia.example") as client:
            yield client


async def ask(web, method, params=None, key="", **headers):
    if key:
        headers["Authorization"] = f"Bearer {key}"
    return await web.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, headers={**SAY, **headers})


async def use(web, key, tool, **arguments):
    answer = (await ask(web, "tools/call", {"name": tool, "arguments": arguments}, key)).json()["result"]
    return answer.get("structuredContent") or answer["content"][0]["text"]


async def test_nobody_gets_in_without_a_key(web, engine):
    key = engine.store.add_key("anna")
    for given in ("", "wrong", key[:-1], key + "x", "anna"):
        refused = await ask(web, "tools/list", key=given)
        assert refused.status_code == 401 and "needs a key" in refused.text and "anna" not in refused.text
    for given in ("Bearer", "Bearer ", f"Basic {key}", key):
        assert (await ask(web, "tools/list", Authorization=given)).status_code == 401
    for path in ("/", "/mcp/", "/docs", "/health/", "//mcp"):
        assert (await web.get(path)).status_code == 401
    assert (await ask(web, "tools/list", key=key)).status_code == 200


async def test_health_says_nothing_else(web):
    answer = await web.get("/health")
    assert answer.status_code == 200 and answer.json() == {"status": "ok"}


async def test_the_same_five_tools_and_no_way_to_connect(web, engine):
    key = engine.store.add_key("anna")
    tools = (await ask(web, "tools/list", key=key)).json()["result"]["tools"]
    assert {t["name"] for t in tools} == {"list_connections", "check", "get_findings", "review_action", "list_checks"}
    assert all(t["annotations"]["readOnlyHint"] for t in tools)
    shown = await use(web, key, "list_connections")
    assert "to_connect" not in shown and "person who runs its server" in shown["note"]
    assert (await use(web, key, "review_action", action="hcloud image delete 5"))["decision"] != "allowed"


async def test_a_web_page_cannot_use_it(web, engine):
    key = engine.store.add_key("anna")
    assert (await ask(web, "tools/list", key=key, Origin="https://evil.example")).status_code == 403


async def test_a_removed_key_stops_at_once(web, engine):
    key, other = engine.store.add_key("anna"), engine.store.add_key("ben")
    assert engine.store.remove_key("anna") and not engine.store.remove_key("anna")
    assert (await ask(web, "tools/list", key=key)).status_code == 401
    assert (await ask(web, "tools/list", key=other)).status_code == 200
    new = engine.store.add_key("ben")
    assert (await ask(web, "tools/list", key=other)).status_code == 401 and (await ask(web, "tools/list", key=new)).status_code == 200


async def test_review_does_not_look_at_files_on_the_server(web, engine, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "x.sh").write_text("hcloud server delete 1")
    key = engine.store.add_key("anna")
    there, missing = await use(web, key, "review_action", action="bash x.sh"), await use(web, key, "review_action", action="bash y.sh")
    assert {**there, "action": ""} == {**missing, "action": ""}


def test_a_key_is_stored_only_as_a_fingerprint(engine):
    key = engine.store.add_key("anna")
    assert len(key) > 45 and key != engine.store.add_key("ben")
    dump = "\n".join(sqlite3.connect(engine.store.path).iterdump())
    assert key not in dump and "anna" in dump
    assert key not in redact(f"use {key} please")
    assert engine.store.key_owner(key) == "anna" and engine.store.keys()[0]["used"]


def test_the_key_command(monkeypatch, capsys):
    assert cli.main(["key", "anna"]) == 1 and "terminal" in capsys.readouterr().err  # an AI agent has no terminal
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    assert cli.main(["key", "../anna"]) == 2 and capsys.readouterr()
    assert cli.main(["key", "anna"]) == 0
    key = re.search(r"oortia_\S+", capsys.readouterr().out).group()
    store = Oortia().store
    assert store.key_owner(key) == "anna"
    monkeypatch.setattr(cli, "_yes", lambda question: False)
    assert cli.main(["key", "anna"]) == 1 and store.key_owner(key) == "anna"
    assert cli.main(["key"]) == 0 and "anna" in capsys.readouterr().out
    assert cli.main(["key", "anna", "--remove"]) == 0 and not store.key_owner(key)
    assert cli.main(["key", "anna", "--remove"]) == 1


def test_it_does_not_start_without_a_key(capsys):
    assert cli.main(["serve"]) == 1 and "oortia key anna" in capsys.readouterr().err


def test_times():
    assert [team.seconds(t) for t in ("24h", "1d", "15m", " 2H ")] == [86400, 86400, 900, 7200]
    for wrong in ("", "5m", "0h", "24", "1w", "-1h", "1h1m"):
        with pytest.raises(ValueError, match="does not work"):
            team.seconds(wrong)


@pytest.mark.parametrize("slow", [0, 0.5], ids=["fast", "slow computer"])
def test_the_timer_checks_what_is_due_and_survives_a_failure(engine, monkeypatch, slow):
    for id in ("aws", "google:a", "google:b"):
        engine.store.confirm(id, id.split(":")[0], id, "x")
    looked, stop = [], threading.Event()

    def check(target):
        time.sleep(slow)
        looked.append(target)
        engine.store.start_scan(target, target)
        engine.store.finish_scan(target, None, "refused") if target == "aws" else engine.store.finish_scan(target, {"findings": []})
        if target == "aws":
            raise RuntimeError("refused")

    monkeypatch.setattr(engine, "check", check)
    timer = threading.Thread(target=team.keep_checking, args=(engine, 3600, stop, 0.02))
    timer.start()
    end = time.time() + 30
    while (len(looked) < 3 or team.due(engine, 3600)) and time.time() < end:
        time.sleep(0.02)
    time.sleep(0.3)  # time enough to look again many times
    stop.set()
    timer.join(10)
    assert not timer.is_alive() and looked == ["aws", "google:a", "google:b"], "each one once, and a failure does not repeat all the time"
    assert not team.due(engine, 3600)
    assert team.due(engine, 3600, lambda: time.time() + 3601) == ["aws", "google:a", "google:b"]


def test_ten_people_asking_make_one_check(engine, monkeypatch):
    go, runs = threading.Event(), []
    monkeypatch.setattr(engine, "_run", lambda id, *rest: (runs.append(id), go.wait(5)))
    ids = {engine.start("demo") for _ in range(10)}
    other = engine.start("demo", ["cost"])
    assert len(ids) == 1 and other not in ids
    go.set()
    end = time.time() + 5
    while engine._busy and time.time() < end:
        time.sleep(0.01)
    assert sorted(runs) == sorted([*ids, other]) and not engine._busy


def test_old_checks_are_cleared(engine, monkeypatch):
    monkeypatch.setattr("oortia.store.KEEP", 3)
    for id, target in (("other", "aws"), ("1", "demo"), ("2", "demo"), ("3", "demo"), ("4", "demo"), ("5", "demo")):
        engine.store.start_scan(id, target)
        engine.store.finish_scan(id, {"findings": [1, 2]})
    assert [id for id in ("other", "1", "2", "3", "4", "5") if engine.store.scan(id)] == ["other", "3", "4", "5"]
    assert engine.store.last_scan("demo")["problems"] == 2


def test_the_real_server_starts_and_stops(engine):
    import uvicorn

    key = engine.store.add_key("anna")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(team.application(engine), port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    end = time.time() + 15
    while not server.started and time.time() < end:
        time.sleep(0.05)
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    with httpx.Client(base_url=f"http://127.0.0.1:{port}", headers=SAY, trust_env=False) as client:
        assert client.post("/mcp", json=body).status_code == 401
        assert len(client.post("/mcp", json=body, headers={"Authorization": f"Bearer {key}"}).json()["result"]["tools"]) == 5
        assert client.post("/mcp", content=b"x" * 300_000, headers={"Authorization": f"Bearer {key}"}).status_code == 413
    server.should_exit = True
    thread.join(10)
    assert not thread.is_alive()


def test_hints_fit_the_place(monkeypatch):
    text = "Run oortia connect aws, or oortia check. The oortia project, uvx oortia-x and ~/.oortia stay."
    assert here(text) == text
    monkeypatch.setenv("OORTIA_RUN", "docker exec -it oortia oortia")
    want = "Run docker exec -it oortia oortia connect aws, or docker exec -it oortia oortia check. The oortia project, uvx oortia-x and ~/.oortia stay."
    assert here(text) == want
    assert here({"a": ["oortia demo", 1, None]}) == {"a": ["docker exec -it oortia oortia demo", 1, None]}
