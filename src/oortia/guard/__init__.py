"""Reviews what an agent wants to do to a cloud: allowed, needs a person, or blocked.

No AI is involved. The rules are plain tables in policy.py.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from typing import Any

from .policy import Decision, code, review_command, review_tool, unclear

__all__ = ["Decision", "review", "review_command", "review_tool"]

#: How people name the input that holds a command or a program in their own tools, such as "shell_command" or "pythonCode".
_COMMAND = re.compile(r"(^|_)(commands?|cmds?|cli|argv|shell|bash|powershell|script)(_|$)")
_CODE = re.compile(r"(^|_)(code|script|program|source)(_|$)")


def _named(value: Any, name: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    if isinstance(value, dict) and depth < 5:
        plain = {re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key)).lower(): inner for key, inner in value.items()}
        for key, inner in plain.items():
            yield from _named(inner, f"{name}_{key}", depth + 1)
            rest = next((plain[k] for k in ("args", "arguments", "argv", "parameters") if isinstance(plain.get(k), list)), None)
            if rest and isinstance(inner, str):  # {"command": "terraform", "args": ["destroy"]}
                yield f"{name}_{key}", " ".join(map(str, [inner, *rest]))
    elif isinstance(value, list | tuple) and value and all(isinstance(v, str) for v in value):
        # ["terraform", "destroy"] can be one command in pieces, or a list of commands.
        yield from ((name, text) for text in (" ".join(value), "\n".join(value)))
    elif isinstance(value, list | tuple) and depth < 5:
        for inner in value:
            yield from _named(inner, name, depth + 1)
    elif isinstance(value, str) and value.strip():
        yield name, value


def review(tool: str, arguments: dict[str, Any] | None = None, server: str = "") -> Decision:
    """For an agent you build yourself: call this before each tool call, and run the tool only if `.stop` is false.

    It looks at the tool's name, and at inputs whose names say that they hold a command or a program.
    `server` is the MCP server that the tool belongs to, if there is one.
    """
    try:
        found = [review_tool(tool, arguments or {}, server)]
        for name, text in _named(arguments):
            if _COMMAND.search(name):
                found.append(review_command(text))
                if os.name == "nt":  # nobody says which shell will run the line, so read it both ways
                    found.append(review_command(text, windows=True))
            if _CODE.search(name):
                found.append(code(text, "program"))
        return max(found, key=lambda d: d.weight)  # of two equal ones the first, which names the tool
    except Exception:  # noqa: BLE001 - a crash must not let an action through
        return unclear("OORTIA could not read this action, so it was stopped.")
