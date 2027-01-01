"""What a person has to type here to start OORTIA. After uvx, the plugin or Docker, the word `oortia` alone does not work."""

from __future__ import annotations

import os
import re
import sys
from importlib.metadata import PackageNotFoundError, distribution
from pathlib import Path
from typing import Any

SOURCE = "git+https://github.com/vineethnj/oortia"
_HINT = re.compile(
    r"(?<![\w./@:-])oortia (?=(?:demo|connect|connections|check|checks|findings|show|dismiss|restore|forget|policy|log|install|uninstall|serve|key)\b)"
)


def temporary() -> bool:
    """uvx runs programs from a place that can be emptied at any time."""
    return "archive-v0" in Path(sys.prefix).parts


def source() -> str:
    """What pip and uv need to fetch this copy again. They leave a note about an address, and none about PyPI."""
    try:
        return SOURCE if distribution("oortia").read_text("direct_url.json") else "oortia"
    except PackageNotFoundError:
        return SOURCE


def call() -> str:
    if os.environ.get("OORTIA_RUN"):
        return os.environ["OORTIA_RUN"]
    if not temporary():
        return "oortia"
    return "uvx oortia" if source() == "oortia" else f"uvx --from {SOURCE} oortia"


def in_docker() -> bool:
    return os.environ.get("OORTIA_RUN", "").startswith("docker ")


def here(value: Any) -> Any:
    """The same text or data, with hints such as `oortia connect` written the way they work here. Use it once, on the way out."""
    if isinstance(value, str):
        return _HINT.sub(lambda _: call() + " ", value)
    if isinstance(value, dict):
        return {k: here(v) for k, v in value.items()}
    return [here(v) for v in value] if isinstance(value, list) else value
