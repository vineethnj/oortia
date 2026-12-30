"""What a person has to type here to start OORTIA. After uvx, the plugin or Docker, the word `oortia` alone does not work."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any

SOURCE = "git+https://github.com/vineethnj/oortia"
_HINT = re.compile(
    r"(?<![\w./@:-])oortia (?=(?:demo|connect|connections|check|checks|findings|show|dismiss|restore|forget|policy|log|install|uninstall|serve|key)\b)"
)


def temporary() -> bool:
    """uvx runs programs from a place that can be emptied at any time."""
    return "archive-v0" in Path(sys.prefix).parts


def call() -> str:
    return os.environ.get("OORTIA_RUN") or (f"uvx --from {SOURCE} oortia" if temporary() else "oortia")


def in_docker() -> bool:
    return os.environ.get("OORTIA_RUN", "").startswith("docker ")


def here(value: Any) -> Any:
    """The same text or data, with hints such as `oortia connect` written the way they work here. Use it once, on the way out."""
    if isinstance(value, str):
        return _HINT.sub(lambda _: call() + " ", value)
    if isinstance(value, dict):
        return {k: here(v) for k, v in value.items()}
    return [here(v) for v in value] if isinstance(value, list) else value
