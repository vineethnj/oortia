import base64
import io
import urllib.request
from datetime import UTC, datetime, timedelta

import pytest

from oortia.github.checks import scan
from oortia.github.client import GitHubError, ReadOnlyGitHub, _SameHostOnly

NOW = datetime(2026, 12, 30, tzinfo=UTC)


class Fake:
    def __init__(self, files=None, **answers):
        self.files, self.answers = files or {}, answers

    def get(self, path, **query):
        rest = path.removeprefix("/repos/o/r")
        if rest == "":
            return {"default_branch": "main"}
        if rest.startswith("/git/trees/"):
            return {"tree": [{"type": "blob", "path": p} for p in self.files], "truncated": self.answers.get("truncated", False)}
        if rest.startswith("/contents/"):
            return {"content": base64.b64encode(self.files[rest.removeprefix("/contents/")].encode()).decode()}
        key = {"/branches/main": "branch", "/rules/branches/main": "rules", "/actions/runs": "runs", "/dependabot/alerts": "packages",
               "/secret-scanning/alerts": "secrets"}[rest]
        default = {"branch": {"protected": True}, "runs": {"workflow_runs": []}}.get(key, [])
        answer = self.answers.get(key, default)
        if isinstance(answer, Exception):
            raise answer
        return answer

    list = get


def look(files=None, **answers):
    return scan(Fake(files, **answers), "o/r", now=NOW)


def ids(outcome):
    return sorted(f.check for f in outcome.findings)


def test_a_healthy_repository_is_quiet():
    good = "on: pull_request\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: x/y@" + "a" * 40 + "\n      - run: echo ${{ github.sha }}\n"
    out = look({"a.py": "", ".env.example": "", ".github/workflows/ci.yml": good})
    assert [f.check for f in out.findings if f.severity != "low"] == [] and out.not_checked == []


WF = ".github/workflows/x.yml"


@pytest.mark.parametrize(("text", "check"), [
    ("on: pull_request_target\njobs:\n a:\n  steps:\n   - uses: actions/checkout@v4\n     with:\n      ref: ${{ github.event.pull_request.head.sha }}\n", "github.workflow-takeover"),
    ("jobs:\n a:\n  steps:\n   - run: echo ${{ github.event.issue.title }}\n", "github.workflow-takeover"),
    ("jobs:\n a:\n  steps:\n   - run: |\n       set -e\n       echo \"${{ github.head_ref }}\"\n", "github.workflow-takeover"),
    ("jobs:\n a:\n  steps:\n   - uses: x/y@v1\n", "github.moving-action"),
    ("env:\n  AWS_SECRET_ACCESS_KEY: ${{ secrets.K }}\n", "github.permanent-cloud-key"),
])  # fmt: skip
def test_risky_workflows(text, check):
    assert ids(look({WF: text})) == [check]


@pytest.mark.parametrize("text", [
    "on: pull_request_target\njobs:\n a:\n  steps:\n   - uses: actions/labeler@v5\n",
    "jobs:\n a:\n  steps:\n   - env:\n      T: ${{ github.event.issue.title }}\n     run: echo \"$T\"\n",
    "# on: pull_request_target  ref: ${{ github.head_ref }}\non: push\n",
    "jobs:\n a:\n  if: github.head_ref == 'x'\n  steps:\n   - run: |\n       echo hi\n     env:\n       B: ${{ github.head_ref }}\n",
])
def test_safe_workflows(text):
    assert ids(look({WF: text})) == []


@pytest.mark.parametrize(("path", "found"), [(".env", "high"), ("deploy/prod.pem", "high"), ("terraform.tfstate", "high"), ("tests/fixtures/key.pem", "low"),
                                             (".env.example", None), ("src/environment.py", None), ("keys.md", None)])
def test_secret_files(path, found):
    assert [f.severity for f in look({path: ""}).findings] == ([found] if found else [])


def test_branch_rules():
    assert ids(look(branch={"protected": False})) == ["github.unprotected-branch"]
    assert ids(look(branch={"protected": False}, rules=[{"type": "pull_request"}])) == []


def run(id, conclusion, days=1, event="push"):
    return {"workflow_id": id, "name": f"W{id}", "conclusion": conclusion, "event": event, "run_number": 1, "created_at": (NOW - timedelta(days=days)).isoformat()}


def test_only_the_newest_run_on_the_real_branch_counts():
    runs = [run(1, "success"), run(1, "failure"), run(2, "failure"), run(3, "failure", event="pull_request"), run(4, "failure", days=200)]
    assert [f.title for f in look(runs={"workflow_runs": runs}).findings] == ["The workflow W2 fails on main"]


def test_no_access_is_a_gap_and_not_a_pass():
    out = look(packages=GitHubError(403, "x"), secrets=GitHubError(404, "x"))
    assert len(out.not_checked) == 2 and out.run["security"] == out.total["security"] - 2


def test_a_file_list_cut_short_is_a_gap():
    assert any("too large" in n.reason for n in look({"a": ""}, truncated=True).not_checked)


def test_client_only_sends_get_to_github(monkeypatch):
    sent = []

    def answer(request, timeout):
        sent.append((request.get_method(), request.full_url, request.get_header("Authorization")))
        return io.BytesIO(b"[]")

    client = ReadOnlyGitHub("token-value")
    client._open = answer
    client.list("/repos/o/r/x", state="open")
    assert sent == [("GET", "https://api.github.com/repos/o/r/x?per_page=100&page=1&state=open", "Bearer token-value")]
    for bad in ("repos/x", "/repos/../../x"):
        with pytest.raises(ValueError):
            client.get(bad)


def test_token_is_not_sent_to_another_site():
    request = urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer t"})
    for url in ("https://evil.example/x", "https://api.github.com.evil.example/x", "http://api.github.com/x"):
        with pytest.raises(GitHubError):
            _SameHostOnly().redirect_request(request, None, 302, "", {}, url)
