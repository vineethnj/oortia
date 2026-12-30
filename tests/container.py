"""Tests the finished Docker image from outside, the way a team uses it. Needs Docker, no cloud and no login.

    docker build -t oortia . && python tests/container.py oortia

It makes its own containers and storage, all named oortia-test-..., and removes them at the end.
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

IMAGE = sys.argv[1] if len(sys.argv) > 1 else "oortia"
NAME = f"oortia-test-{os.getpid()}"
SAFE = ["--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "-v", f"{NAME}:/data"]
# A pretend connection, so that the timer has something to do without any cloud.
PRETEND = "from oortia.store import Store; Store().confirm('demo', 'demo', 'made-up company', 'x')"
wrong = 0


def docker(*args, fine=True):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False)
    if fine and done.returncode:
        raise SystemExit(f"docker {' '.join(args)}\n{done.stdout}{done.stderr}")
    return (done.stdout + done.stderr).strip()


def right(what, fine):
    global wrong
    wrong += not fine
    print("ok   " if fine else "WRONG", what, flush=True)


def ask(port, method, params=None, key="", path="/mcp"):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"} | ({"Authorization": f"Bearer {key}"} if key else {})
    try:
        with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}{path}", body if path == "/mcp" else None, headers), timeout=20) as answer:
            return answer.status, json.load(answer)
    except urllib.error.HTTPError as error:
        return error.code, {}


def use(port, key, tool, **arguments):
    return ask(port, "tools/call", {"name": tool, "arguments": arguments}, key)[1]["result"]["structuredContent"]


def start():
    docker("run", "-d", "--name", NAME, *SAFE, "-p", "127.0.0.1::8080", IMAGE)
    for _ in range(60):
        try:
            port = docker("port", NAME, "8080").splitlines()[0].rsplit(":", 1)[1]
            if ask(port, "", path="/health")[1] == {"status": "ok"}:
                return port
        except (OSError, IndexError):  # not ready yet
            pass
        time.sleep(0.5)
    raise SystemExit("It did not start:\n" + docker("logs", NAME))


try:
    docker("volume", "create", NAME)
    right("it does not start before somebody has a key", "Nobody has a key yet" in docker("run", "--rm", *SAFE, IMAGE, fine=False))
    right("a key is not shown to a program", "A person must do this" in docker("run", "--rm", *SAFE, IMAGE, "key", "anna", fine=False))
    key = re.search(r"oortia_[\w-]{40,}", docker("run", "--rm", "-t", *SAFE, IMAGE, "key", "anna")).group()
    docker("run", "--rm", *SAFE, "--entrypoint", "python", IMAGE, "-c", PRETEND)

    port = start()
    right("it runs as an ordinary user", docker("exec", NAME, "id", "-u") == "1000")
    right("nobody gets in without a key", ask(port, "tools/list")[0] == 401 and ask(port, "tools/list", key="oortia_" + "x" * 43)[0] == 401)
    tools = ask(port, "tools/list", key=key)[1]["result"]["tools"]
    right("five tools, and all of them only read", len(tools) == 5 and all(t["annotations"]["readOnlyHint"] for t in tools))
    right("the guard answers", use(port, key, "review_action", action="aws ec2 delete-snapshot --snapshot-id s")["decision"] == "blocked")
    for _ in range(40):
        last = use(port, key, "list_connections")["connected"][0].get("last_check", {})
        if last.get("status") == "done":
            break
        time.sleep(0.5)
    right("the timer checked what is connected, without being asked", last.get("status") == "done" and last["problems"] > 0)
    report = use(port, key, "get_findings", scan_id=last["scan_id"])
    right("its report can be read", report["status"] == "done" and len(report["problems"]) == 5)
    right("a missing login points to the Docker page", "docs/docker.md" in docker("exec", NAME, "oortia", "connect", "google", "x-1", "--account", "x-1", fine=False))
    right("ssh is there, for servers", "OpenSSH" in docker("exec", NAME, "ssh", "-V"))
    right("the key is nowhere in its output", key not in docker("logs", NAME))
    right("nothing went wrong inside", "Traceback" not in docker("logs", NAME))

    began = time.time()
    docker("stop", NAME)
    right("it stops quickly", time.time() - began < 8)
    docker("rm", NAME)
    port = start()
    right("a new container keeps the key and the reports", use(port, key, "list_connections")["connected"][0]["last_check"]["scan_id"] == last["scan_id"])
    docker("exec", NAME, "oortia", "key", "anna", "--remove")
    right("a removed key stops at once", ask(port, "tools/list", key=key)[0] == 401)
    for _ in range(80):
        health = docker("inspect", "-f", "{{.State.Health.Status}}", NAME)
        if health == "healthy":
            break
        time.sleep(0.5)
    right("Docker sees that it is healthy", health == "healthy")
finally:
    docker("rm", "-f", NAME, fine=False)
    docker("volume", "rm", NAME, fine=False)
sys.exit(1 if wrong else 0)
