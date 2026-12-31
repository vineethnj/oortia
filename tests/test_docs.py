"""The documents must not promise things the program does not do."""

import re
from pathlib import Path

import pytest

from oortia.cli import _parser
from oortia.mcp_server import NOT_COVERED, catalogue

ROOT = Path(__file__).parent.parent
PAGES = [ROOT / name for name in ("README.md", "DATA.md", "SECURITY.md", "docs/guard.md", "docs/checks.md", "docs/add-a-cloud.md", "docs/docker.md", "docs/agents.md", "skills/check/SKILL.md")]


def checks_page() -> str:
    lines = ["# Everything OORTIA checks", "", f"{len(catalogue())} checks. `oortia checks` prints the same list.", ""]
    for area in dict.fromkeys(c["area"] for c in catalogue()):
        lines += [f"## {area}", "", "| Where | What it looks for |", "|---|---|"]
        lines += [f"| {c['place']} | {c['looks_for']} |" for c in catalogue() if c["area"] == area] + [""]
    return "\n".join([*lines, "## Not covered yet", "", *[f"- {n}" for n in NOT_COVERED], ""])


def test_the_list_of_checks_is_current():
    assert (ROOT / "docs/checks.md").read_text(encoding="utf-8") == checks_page(), "run: python tests/test_docs.py"


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_every_command_in_the_documents_exists(page):
    known = set(_parser()._subparsers._group_actions[0].choices)
    used = set(re.findall(r"^(?:docker \S.* )?oortia ((?!http)[a-z]+)|`(?:docker [^`]* )?oortia ([a-z]+)", page.read_text(encoding="utf-8"), re.M))
    assert {a or b for a, b in used} <= known


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_links_between_documents_work(page):
    for link in re.findall(r"\]\((?!http)([^)#]+)\)", page.read_text(encoding="utf-8")):
        assert (page.parent / link).exists(), link


if __name__ == "__main__":
    (ROOT / "docs/checks.md").write_text(checks_page(), encoding="utf-8", newline="\n")
