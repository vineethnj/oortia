"""An agent waits only so long for the guard. A command that keeps it busy would then run without an answer,
so no text may make it slow, use much memory, or stop with an error."""

import json
import re
import time
import tracemalloc

import pytest

from oortia.guard import review_command, review_tool
from oortia.guard.shell import LONGEST, commands
from oortia.redact import clean, redact, replace_them

VARIABLES = "A0=xxxxxxxxxx; " + "; ".join(f"A{i}=" + f"$A{i - 1}" * 8 for i in range(1, 9)) + "; aws s3 rb s3://b --force $A8"
ALIASES = "; ".join(f"alias a{i}='a{i + 1} a{i + 1}'" for i in range(30)) + "\na0"

# Each of these once took from seconds to hours.
SLOW = ["ssh h '" + "dd " * 9000, "aws s3 rm s3://b " + "password" * 5000, "curl " + "sk-https://" * 5000, "curl " + "$URL" * 10000, "curl " + "mutation " * 6000,
        "curl " + "remove9a" * 6000, "gcloud " + "snapshot " * 6000, "<<E" * 15000, "ssh h '" + "/proc/" * 9000, "`a`" * 15000, "$(" * 15000, "ssh " * 12000,
        "a" * 50000, "'" * 50001, "{" * 50000, "\\\n" * 25000, "x=" * 25000, VARIABLES, ALIASES]  # fmt: skip


@pytest.mark.parametrize("line", SLOW, ids=lambda line: re.sub(r"[^\w$]+", "-", line[:14]))
def test_no_command_keeps_the_guard_busy(line):
    begin = time.perf_counter()
    for windows in (False, True):
        review_command(line, windows=windows)
    review_tool("mcp__aws__run_command", {"text": line})
    assert "\0" not in clean(redact(line)) and replace_them([line], "x")
    assert time.perf_counter() - begin < 15, "a slow computer needs about 3 seconds"


def test_variables_inside_variables_do_not_fill_the_memory():
    tracemalloc.start()
    decision = review_command(VARIABLES)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert decision.decision == "needs a person" and peak < 30_000_000


def test_what_cannot_be_read_needs_a_person():
    for line in ("echo " + "a" * LONGEST, "eval '" * 3 + VARIABLES, "$(" * 3000 + "aws s3 ls" + ")" * 3000):
        assert review_command(line).decision == "needs a person", line[:40]


def test_a_long_file_written_by_a_command_is_still_fine():
    assert review_command("cat > notes.txt <<'EOF'\n" + "just words\n" * 20000 + "EOF").decision == "not a cloud action"
    assert review_command("cat > notes.txt <<'EOF'\n" + "just words\n" * 20000 + "EOF\naws s3 rb s3://b --force").decision == "needs a person"


def test_a_text_inside_a_command_can_hold_the_text_of_the_whole_line():
    assert review_command("bash -c 'aws ec2 terminate-instances --instance-ids i-1 <<E\nE\n'").decision == "needs a person"
    assert [c.argv[0] for c in commands("bash <<EOF\nssh h 'bash <<X\nrm -rf /srv\nX\n'\nEOF")]


def test_a_makefile_that_grows_needs_a_person(tmp_path):
    many = "\n".join(f"A{i} = " + f"$(A{i - 1})" * 9 for i in range(1, 4))
    (tmp_path / "Makefile").write_text("A = " + "x" * 90_000 + f"\n{many}\ngo:\n\t" + "echo $(A) ; " * 5000)
    assert review_command("make go", str(tmp_path)).decision == "needs a person"
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"go": "echo " + "a" * LONGEST}}))
    assert review_command("npm run go", str(tmp_path)).decision == "needs a person"
