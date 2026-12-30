"""The GitHub checks. File and workflow names can be written by strangers, so they are only ever data."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.error import URLError

from ..models import Finding, NotChecked
from ..scan import Gaps, Memo, Outcome, Registry, Skip, run_checks
from .client import GitHubError

GITHUB = Registry()
Found = Iterator[Finding]


class Context(Gaps):
    def __init__(self, github: Any, repo: str, now: datetime, memo: Memo) -> None:
        super().__init__()
        self.github, self.repo, self.now, self._memo = github, repo, now, memo

    def get(self, path: str, **query: Any) -> Any:
        return self._memo.get((path, repr(sorted(query.items()))), lambda: self.github.get(f"/repos/{self.repo}{path}", **query))

    def list(self, path: str, **query: Any) -> list[Any]:
        return self._memo.get(("list", path, repr(sorted(query.items()))), lambda: self.github.list(f"/repos/{self.repo}{path}", **query))

    @property
    def branch(self) -> str:
        return self.get("")["default_branch"]

    def files(self) -> list[str]:
        tree = self.get(f"/git/trees/{self.branch}", recursive=1)
        if tree.get("truncated"):
            self.note(NotChecked("security", "Some files", "The repository is too large for GitHub to list in full."))
        return [f["path"] for f in tree["tree"] if f["type"] == "blob"]

    def workflows(self) -> dict[str, str]:
        texts = {}
        for path in self.files():
            if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path):
                body = self.get(f"/contents/{path}", ref=self.branch)
                texts[path] = base64.b64decode(body.get("content", "")).decode("utf-8", "replace")
        return texts

    def finding(self, check: str, area: str, **fields: Any) -> Finding:
        return Finding(check=check, area=area, account=self.repo, **fields)


def explain(error: Exception) -> Skip:
    if isinstance(error, Skip):
        return error
    if isinstance(error, GitHubError):
        if error.status == 401:
            return Skip("The GitHub login is not valid any more.", "Run: gh auth login")
        if error.status in (403, 429):
            return Skip("GitHub refused: this login has no access, or the feature is off, or the hourly limit is used up.",
                        "Use a login that can manage the repository, or turn the feature on under Settings > Security.")  # fmt: skip
        if error.status == 404:
            return Skip("GitHub says this does not exist, or this login may not see it.", "Check the name, or run: gh auth login")
        return Skip(str(error))
    if isinstance(error, (URLError, TimeoutError)):
        return Skip("GitHub could not be reached from this computer.", "Check the internet connection, then repeat.")
    return Skip(f"OORTIA hit an internal error ({type(error).__name__}). Please report this.")


@GITHUB.check("github.leaked-secret", "security", "Leaked secrets that GitHub has found")
def leaked_secrets(ctx: Context) -> Found:
    alerts = ctx.list("/secret-scanning/alerts", state="open")
    if alerts:
        kinds = sorted({a.get("secret_type_display_name") or a.get("secret_type", "secret") for a in alerts})
        yield ctx.finding(
            "github.leaked-secret", "security", severity="critical", certainty="likely",
            title=f"{len(alerts)} leaked secret(s) in the code are still open", resource=f"{ctx.repo}/security/secret-scanning",
            evidence=[f"GitHub lists: {', '.join(kinds[:5])}"],
            why="Anyone who can read the repository or its history can use them.",
            fix="Replace each secret with a new one first. Then remove it from the code and close the alert.",
            undo="Nothing to undo. A leaked secret must not be used again.",
        )  # fmt: skip


SECRET_FILES = re.compile(
    r"(^|/)(\.env(\.(prod|production|local|staging|live))?|id_rsa|id_ed25519|id_ecdsa|credentials\.json|service-?account[^/]*\.json"
    r"|[^/]+\.(pem|p12|pfx|key|keystore)|[^/]+\.tfstate(\.backup)?|\.aws/credentials|\.netrc|\.pgpass)$",
    re.I,
)
SAMPLE = re.compile(r"(^|/)(tests?|__tests__|fixtures?|examples?|samples?|docs?|testdata|spec)(/|$)|example|sample|public", re.I)


@GITHUB.check("github.secret-file", "security", "Files that usually hold passwords or keys")
def secret_files(ctx: Context) -> Found:
    for path in ctx.files():
        if SECRET_FILES.search(path):
            sample = bool(SAMPLE.search(path))
            yield ctx.finding(
                "github.secret-file", "security", severity="low" if sample else "high", certainty="not sure" if sample else "likely",
                title=f"{path} looks like a file that holds secrets", resource=f"{ctx.repo}/{path}",
                evidence=[f"The file is in the {ctx.branch} branch", "Judged by its name only. OORTIA did not open it"],
                why="Secrets in Git stay in its history, even after the file is deleted.",
                fix="If it holds real secrets, replace them with new ones first, then remove the file and add it to .gitignore.",
                undo="Restore the file from Git history.",
            )  # fmt: skip


OUTSIDER_TEXT = re.compile(
    r"\$\{\{[^}]*github\.(event\.(issue|pull_request|comment|review|discussion|review_comment)\.(title|body)"
    r"|event\.pull_request\.head\.(ref|label)|head_ref|event\.(head_commit|commits)[^}]*\.message)[^}]*\}\}"
)


def script_lines(text: str) -> Iterator[tuple[int, str]]:
    """(line number, line) for lines inside `run:` or `script:` steps of a workflow."""
    inside: int | None = None
    for number, line in enumerate(text.splitlines(), 1):
        indent = len(line) - len(line.lstrip())
        if inside is not None and line.strip() and indent <= inside:
            inside = None
        start = re.match(r"^(\s*(?:-\s+)?)(run|script):\s*(.*)$", line)
        if inside is None and start:
            if re.match(r"[|>]", start.group(3)):
                inside = len(start.group(1))
            else:
                yield number, start.group(3)
        elif inside is not None:
            yield number, line


@GITHUB.check("github.workflow-takeover", "security", "Automated builds that strangers could take over")
def workflow_takeover(ctx: Context) -> Found:
    for path, text in ctx.workflows().items():
        code = "\n".join(line.split(" #")[0] if not line.lstrip().startswith("#") else "" for line in text.splitlines())
        if re.search(r"\bpull_request_target\b", code) and re.search(
            r"ref:\s*\$\{\{\s*github\.(event\.pull_request\.head\.(sha|ref)|head_ref)", code
        ):
            yield ctx.finding(
                "github.workflow-takeover", "security", severity="high", certainty="likely",
                title=f"A stranger's pull request may run with your secrets in {path}", resource=f"{ctx.repo}/{path}#target",
                evidence=["The workflow starts on pull_request_target, which can use secrets", "It checks out the pull request's own code"],
                why="Anyone could open a pull request that copies your secrets out.",
                fix="Use the pull_request trigger, or do not check out the pull request's code in this workflow.",
                undo="Restore the file from Git history.",
            )  # fmt: skip
        hits = [number for number, line in script_lines(code) if OUTSIDER_TEXT.search(line)]
        if hits:
            yield ctx.finding(
                "github.workflow-takeover", "security", severity="high", certainty="likely",
                title=f"Text written by strangers is run as a command in {path}", resource=f"{ctx.repo}/{path}#text",
                evidence=[f"Line {n} puts a title, comment or branch name straight into a script" for n in hits[:3]],
                why="A specially written title or branch name can run commands in your build.",
                fix="Put the value in an env: setting first, and use it in the script as a quoted variable.",
                undo="Restore the file from Git history.",
            )  # fmt: skip


@GITHUB.check("github.permanent-cloud-key", "security", "Permanent cloud keys used by builds")
def permanent_keys(ctx: Context) -> Found:
    for path, text in ctx.workflows().items():
        if re.search(r"aws-access-key-id:\s*\$\{\{\s*secrets\.|AWS_SECRET_ACCESS_KEY:\s*\$\{\{\s*secrets\.", text):
            yield ctx.finding(
                "github.permanent-cloud-key", "security", severity="medium", certainty="certain",
                title=f"{path} signs in to AWS with a permanent key", resource=f"{ctx.repo}/{path}",
                evidence=["The workflow reads an AWS access key from the repository's secrets"],
                why="The key works for ever if it leaks. A short-lived login ends within hours.",
                fix="Let GitHub sign in to AWS with OIDC and a role, then delete the key.",
                undo="Restore the file from Git history, and create a new key.",
            )  # fmt: skip


@GITHUB.check("github.moving-action", "security", "Outside build steps that can change without notice")
def moving_actions(ctx: Context) -> Found:
    for path, text in ctx.workflows().items():
        used = re.findall(r"^\s*(?:-\s+)?uses:\s*[\"']?([\w.-]+/[\w./-]+)@([\w./-]+)", text, re.M)
        loose = sorted({f"{name}@{ref}" for name, ref in used
                        if not name.startswith(("actions/", "github/")) and not re.fullmatch(r"[0-9a-f]{40}", ref)})  # fmt: skip
        if loose:
            yield ctx.finding(
                "github.moving-action", "security", severity="low", certainty="certain",
                title=f"{path} uses outside steps that can change without notice", resource=f"{ctx.repo}/{path}",
                evidence=[f"Not fixed to one exact version: {', '.join(loose[:6])}"],
                why="If the step's author is hacked, the new code runs in your build with your secrets.",
                fix="Replace the version with the full commit ID, and let Dependabot keep it up to date.",
                undo="Restore the file from Git history.",
            )  # fmt: skip


@GITHUB.check("github.weak-package", "security", "Packages with known security holes")
def weak_packages(ctx: Context) -> Found:
    alerts = ctx.github.get(f"/repos/{ctx.repo}/dependabot/alerts", state="open", per_page=100)
    serious = [a for a in alerts if a.get("security_advisory", {}).get("severity") in ("critical", "high")]
    if serious:
        names = sorted({a["dependency"]["package"]["name"] for a in serious})
        critical = sum(a["security_advisory"]["severity"] == "critical" for a in serious)
        more = " or more" if len(alerts) == 100 else ""
        yield ctx.finding(
            "github.weak-package", "security", severity="high" if critical else "medium", certainty="certain",
            title=f"{len(serious)}{more} serious security alerts on packages this project uses", resource=f"{ctx.repo}/security/dependabot",
            evidence=[f"{critical} critical and {len(serious) - critical} high", f"Packages: {', '.join(names[:8])}"],
            why="Attackers scan for these known holes. Not every one can be reached in your code.",
            fix="Merge the Dependabot updates, starting with the critical ones, and run your tests.",
            undo="Revert the update.",
        )  # fmt: skip


@GITHUB.check("github.unprotected-branch", "deployments", "Rules that protect the main branch")
def unprotected_branch(ctx: Context) -> Found:
    branch = ctx.branch
    if ctx.get(f"/branches/{branch}").get("protected") or ctx.get(f"/rules/branches/{branch}"):
        return
    yield ctx.finding(
        "github.unprotected-branch", "deployments", severity="medium", certainty="certain",
        title=f"Anyone with write access can change {branch} without a review", resource=f"{ctx.repo}/tree/{branch}",
        evidence=[f"The branch {branch} has no protection and no rules"],
        why="A mistake, a stolen login or an AI agent can push straight to your main code, or erase its history.",
        fix="Add a rule that requires a pull request and blocks force pushes.",
        undo="Remove the rule in the repository settings.",
    )  # fmt: skip


@GITHUB.check("github.failing-build", "deployments", "Builds and deployments that fail on the main branch")
def failing_builds(ctx: Context) -> Found:
    runs = ctx.get("/actions/runs", branch=ctx.branch, status="completed", per_page=100, exclude_pull_requests="true")["workflow_runs"]
    newest: dict[int, dict[str, Any]] = {}
    for run in runs:  # newest first
        if run.get("event", "").startswith("pull_request"):
            continue  # a fork can also call its branch "main"
        newest.setdefault(run["workflow_id"], run)
    for run in newest.values():
        when = datetime.fromisoformat(run["created_at"].replace("Z", "+00:00")).astimezone(UTC)
        if run["conclusion"] in ("failure", "timed_out", "startup_failure") and (ctx.now - when).days <= 90:
            yield ctx.finding(
                "github.failing-build", "deployments", severity="medium", certainty="certain",
                title=f"The workflow {run['name']} fails on {ctx.branch}", resource=f"{ctx.repo}/actions/workflows/{run['workflow_id']}",
                evidence=[f"Its latest run ended in {run['conclusion'].replace('_', ' ')} on {when:%Y-%m-%d}", f"Run number {run['run_number']}"],
                why="New code may not be reaching your users, or is going out untested.",
                fix="Open the run, find the first step that failed, and fix that one first.",
                undo="Nothing to undo: this step only looks.",
            )  # fmt: skip


def scan(github: Any, repo: str, areas: Sequence[str] | None = None, now: datetime | None = None) -> Outcome:
    context = Context(github, repo, now or datetime.now(UTC), Memo())
    return run_checks([(c, context) for c in GITHUB.checks if not areas or c.area in areas], explain, workers=6)
