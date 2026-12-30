"""One address for a whole team: the same five read-only tools over HTTP, a key for each person, and checks on a timer.

Nobody gets in without a key. The keys are made in a terminal, shown once, and stored only as fingerprints.
Nothing here can connect an account, make a key or change a cloud.
"""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from typing import Any

from .engine import Oortia
from .store import Store

SHORTEST = 15 * 60
_UNITS = {"m": 60, "h": 3600, "d": 86400}


class Entrance:
    """Stands before every request. Only /health answers without a key, and it says nothing but "ok"."""

    def __init__(self, inside: Any, store: Store) -> None:
        self.inside, self.store = inside, store

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        from anyio.to_thread import run_sync
        from starlette.responses import JSONResponse

        if scope["type"] == "lifespan":
            return await self.inside(scope, receive, send)
        if scope["type"] != "http":
            return await send({"type": "websocket.close", "code": 1008})
        if scope["path"] == "/health":
            return await JSONResponse({"status": "ok"})(scope, receive, send)
        given = next((v.decode("latin-1") for k, v in scope["headers"] if k == b"authorization"), "")
        word, _, key = given.partition(" ")
        if word.lower() == "bearer" and await run_sync(self.store.key_owner, key.strip()):
            return await self.inside(scope, receive, send)
        text = "This OORTIA needs a key. Ask the person who runs it. Send it as: Authorization: Bearer <key>"
        await JSONResponse({"error": text}, 401, {"WWW-Authenticate": 'Bearer realm="OORTIA"'})(scope, receive, send)


def application(engine: Oortia) -> Entrance:
    from mcp.server.transport_security import TransportSecuritySettings

    from .mcp_server import build

    # The address can have any name, so the Host is not checked. A web page is refused by its Origin, and has no key either.
    rules = TransportSecuritySettings(validate_host=False, allowed_origins=[])
    inside = build(engine, shared=True).streamable_http_app(
        stateless_http=True, json_response=True, max_request_body_size=262_144, transport_security=rules
    )
    return Entrance(inside, engine.store)


def seconds(text: str) -> int:
    """24h -> 86400"""
    found = re.fullmatch(r"(\d{1,4})([mhd])", text.strip().lower())
    if not found or (length := int(found.group(1)) * _UNITS[found.group(2)]) < SHORTEST:
        raise ValueError(f"{text!r} does not work. Write a time such as 12h or 1d. The shortest is 15m.")
    return length


def due(engine: Oortia, every: int, clock: Callable[[], float] = time.time) -> list[str]:
    """What was not checked for this long. It asks the stored checks, so a restart does not repeat them."""
    last = {c["id"]: engine.store.last_scan(c["id"]) for c in engine.store.connections()}
    return [id for id, scan in last.items() if not scan or clock() - scan["started"] >= every]


def keep_checking(engine: Oortia, every: int, stop: threading.Event, look_again: float = 60) -> None:
    while True:
        for target in due(engine, every):
            try:
                engine.check(target)
            except Exception:  # noqa: BLE001, S110 - the reason is stored with the check, and the others go on
                pass
            if stop.is_set():
                return
        if stop.wait(look_again):
            return


def serve(host: str, port: int, every: int = 0) -> None:
    import uvicorn

    engine = Oortia()
    if not engine.store.keys():
        raise ValueError("Nobody has a key yet. Make one first, for example: oortia key anna")
    stop = threading.Event()
    if every:
        threading.Thread(target=keep_checking, args=(engine, every, stop), daemon=True, name="timer").start()
    try:
        uvicorn.run(application(engine), host=host, port=port, log_level="warning", server_header=False, limit_concurrency=100, proxy_headers=False)
    finally:
        stop.set()
