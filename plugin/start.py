"""Starts OORTIA from inside the plugin, with the code that came with it. This file and the guard need nothing but Python."""

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from oortia import INSTRUCTIONS, __version__  # noqa: E402

SPOKEN = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
SERVER = ["uv", "run", "--frozen", "--no-dev", "--quiet", "python", str(Path("plugin", "start.py")), "mcp"]
#: Newer agents ask the first one before anything else, and wait only 10 seconds. "Unknown" makes them send the older greeting instead.
#: The real server must not see it: after this question, it no longer accepts that greeting. The others are things OORTIA does not have.
UNKNOWN = ("server/discover", "resources/list", "resources/templates/list", "prompts/list")
FAILED = (
    "OORTIA's tools are not running. The first time, they need the internet. Restart the agent to try again. The guard still works. "
    "If it happens again, this shows why, in {}: uv sync --frozen --no-dev"
)


def tools(command: list[str] = SERVER) -> int:
    """Answer the agent's greeting and "which tools?" at once, and pass everything else on to the real server.

    The first time, uv has to fetch the server's libraries. An agent gives up on a server that says nothing for 30 seconds.
    plugin/tools.json is the real server's own answer, and a test keeps it that way.
    """
    # Agents that know the shared plugin format give each plugin a folder that stays when the plugin is updated.
    # Without it: Codex compares the plugin's folder with the one a person trusted, and leaves out only a few names. ".venv" is one of them.
    kept = os.environ.get("PLUGIN_DATA")
    env = {**os.environ, "UV_PROJECT_ENVIRONMENT": str(Path(kept, "venv")) if kept else ".venv"}
    server = subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    waiting: dict = {}  # questions the real server has not answered yet
    lock = threading.Lock()

    def say(message: dict) -> None:
        with lock:
            sys.stdout.buffer.write(json.dumps(message).encode() + b"\n")
            sys.stdout.buffer.flush()

    def listen() -> None:
        for line in server.stdout:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            greeting = "method" not in message and waiting.pop(message.get("id"), "") == "initialize"
            if not greeting:  # that one was answered already
                say(message)
        server.wait()
        for id in list(waiting):
            if waiting.pop(id, "") != "initialize":
                refuse(id)

    def refuse(id: object) -> None:
        say({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": FAILED.format(ROOT)}})

    listener = threading.Thread(target=listen, daemon=True)
    listener.start()
    for line in sys.stdin.buffer:
        try:
            message = json.loads(line)
        except ValueError:
            continue
        id, method = message.get("id"), message.get("method")
        if method in UNKNOWN:
            say({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "Method not found"}})
            continue
        if method == "initialize":
            wanted = message["params"]["protocolVersion"]
            message["params"]["protocolVersion"] = version = wanted if wanted in SPOKEN else SPOKEN[0]
            about = {"name": "oortia", "title": "OORTIA cloud engineer", "version": __version__}
            result = {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": about, "instructions": INSTRUCTIONS}
            say({"jsonrpc": "2.0", "id": id, "result": result})
        if method == "tools/list":
            say({"jsonrpc": "2.0", "id": id, "result": json.loads((ROOT / "plugin" / "tools.json").read_text(encoding="utf-8"))})
            continue
        if id is not None and method:
            waiting[id] = method
        try:
            server.stdin.write(json.dumps(message).encode() + b"\n")
            server.stdin.flush()
        except OSError:
            if method != "initialize" and waiting.pop(id, ""):
                refuse(id)
    try:
        server.stdin.close()
    except OSError:
        pass
    listener.join(10)
    if server.poll() is None:
        server.terminate()
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["tools"]:
        sys.exit(tools())
    from oortia.cli import main

    sys.exit(main())
