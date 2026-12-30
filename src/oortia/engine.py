"""Ties it together: which login is used, which checks run, and where the result is kept."""

from __future__ import annotations

import re
import threading
import uuid
from collections.abc import Sequence
from typing import Any

from . import __version__
from .cloud import COMPANIES, company
from .models import AREAS, NotChecked, Report
from .scan import Outcome
from .store import Store, now

HELP = (
    "Targets are: demo, server:<name>, google:<project>, azure:<subscription>, aws, aws:<profile>, digitalocean, hetzner, hostinger, ovh, "
    "github:<owner>/<repo>. Any Linux server works, from any company."
)


class NotConnected(Exception):
    """OORTIA has a login it could use, but no person has confirmed it yet."""


def parse(target: str) -> tuple[str, str]:
    kind, _, name = target.strip().partition(":")
    if kind == "demo" and not name:
        return "demo", ""
    if kind == "aws":
        return "aws", name
    if kind == "github":
        from .github.client import REPO

        if REPO.match(name):
            return "github", name
    if kind == "server":
        from .server.reader import HOST

        if HOST.match(name):
            return "server", name
    if kind in COMPANIES and bool(name) == bool(company(kind).part) and re.fullmatch(r"[A-Za-z0-9-]{0,64}", name):
        return kind, name
    raise ValueError(f"Unknown target {target!r}. {HELP}")


def aws_identity(profile: str = "") -> dict[str, str]:
    """Who the AWS login on this computer is. One harmless call, sent before anything is read."""
    from .aws.readonly import ReadOnlyAWS

    aws = ReadOnlyAWS(profile or None)
    who = aws.call("sts", aws.home_region, "get_caller_identity")
    return {"account": who["Account"], "arn": who["Arn"]}


class Oortia:
    """The Python interface. `Oortia().check("google:my-project")` returns a Report. It never changes a cloud."""

    def __init__(self, store: Store | None = None) -> None:
        self.store = store or Store()
        self._busy: dict[tuple, str] = {}  # what runs in the background now, so that ten people asking make one check
        self._lock = threading.Lock()

    # Connections

    def connect_aws(self, profile: str, account: str, arn: str) -> str:
        id = f"aws:{profile}" if profile else "aws"
        self.store.confirm(id, "aws", account, arn)
        return id

    def connect_github(self, repo: str) -> str:
        parse(f"github:{repo}")
        self.store.confirm(f"github:{repo}", "github", repo, "read-only")
        return f"github:{repo}"

    def connect_server(self, name: str, address: str, sudo: bool = False, key: str = "") -> str:
        parse(f"server:{name}")
        self.store.confirm(f"server:{name}", "server", address, "read-only, with sudo" if sudo else "read-only", key)
        return f"server:{name}"

    def connect_cloud(self, kind: str, name: str, account: str) -> str:
        id = f"{kind}:{name}" if name else kind
        parse(id)
        self.store.confirm(id, kind, account, "read-only")
        return id

    # Checks

    def usual(self, target: str = "") -> str:
        """Completes a short target. "" is the only thing that is connected, or AWS among several. "google" is the only Google project."""
        target = target.strip()
        connected = [c["id"] for c in self.store.connections()]
        if target in ("server", "github") or (target in COMPANIES and company(target).part):
            mine = [id for id in connected if id.startswith(target + ":")]
            if not mine:
                example = {"server": " <user>@<address>", "github": " <owner>/<repo>"}.get(target, "")
                name = company(target).label if target in COMPANIES else {"server": "A server", "github": "GitHub"}[target]
                raise NotConnected(f"{name} is not connected yet. Ask a person to run this in their own terminal: oortia connect {target}{example}")
            connected, target = mine, ""
        if target:
            return target
        if len(connected) == 1 or "aws" in connected:
            return "aws" if "aws" in connected else connected[0]
        if connected:
            raise ValueError(f"Say which one to check: {', '.join(connected)}")
        raise NotConnected("Nothing is connected yet. Ask a person to run this in their own terminal: oortia connect <company or server>. Or try: demo")

    def check(self, target: str = "", areas: Sequence[str] | None = None, regions: Sequence[str] | None = None) -> Report:
        """Run the checks now and return the report."""
        target = self.usual(target)
        id = self._begin(target, areas)
        return self._run(id, target, areas, regions)

    def start(self, target: str = "", areas: Sequence[str] | None = None, regions: Sequence[str] | None = None) -> str:
        """Run the checks in the background and return an ID to ask about later."""
        target = self.usual(target)
        same = (target, tuple(sorted(areas or ())), tuple(sorted(regions or ())))
        with self._lock:
            if same in self._busy:
                return self._busy[same]
            id = self._busy[same] = self._begin(target, areas)

        def work() -> None:
            try:
                self._run(id, target, areas, regions)
            except Exception:  # noqa: BLE001, S110 - _run has already stored the reason
                pass
            finally:
                with self._lock:
                    self._busy.pop(same, None)

        threading.Thread(target=work, daemon=True, name=id).start()
        return id

    def report(self, id: str | None = None) -> Report | None:
        scan = self.store.scan(id)
        return Report.from_dict(scan["report"]) if scan and scan["report"] else None

    def _begin(self, target: str, areas: Sequence[str] | None) -> str:
        kind, name = parse(target)
        unknown = set(areas or ()) - set(AREAS)
        if unknown:
            raise ValueError(f"Unknown area {', '.join(sorted(unknown))}. Areas are: {', '.join(AREAS)}.")
        if kind != "demo" and not self.store.connection(target):
            command = f"oortia connect {kind}" + ("" if not name else f" --profile {name}" if kind == "aws" else f" {name}")
            raise NotConnected(f"No person has confirmed {target} yet. Ask them to run this in their own terminal: {command}")
        id = "scan-" + uuid.uuid4().hex[:10]
        self.store.start_scan(id, target)
        return id

    def _run(self, id: str, target: str, areas: Sequence[str] | None, regions: Sequence[str] | None) -> Report:
        started = now()
        try:
            account, seen, outcome = self._look(target, areas, regions)
        except Exception as error:
            self.store.finish_scan(id, None, str(error) or type(error).__name__)
            raise
        report = Report(
            id=id, target=target, account=account, started=started, finished=now(), regions=list(seen),
            findings=sorted(outcome.findings, key=lambda f: f.rank), not_checked=outcome.not_checked,
            checks_run=dict(outcome.run), checks_total=dict(outcome.total), version=__version__,
        )  # fmt: skip
        self.store.finish_scan(id, report.to_dict())
        return report

    def _look(self, target: str, areas: Any, regions: Any) -> tuple[str, list[str], Outcome]:
        kind, name = parse(target)
        if kind == "demo":
            from .demo import look

            return look(areas)
        if kind == "github":
            from .github.checks import scan as scan_github
            from .github.client import ReadOnlyGitHub, find_token

            return name, [], scan_github(ReadOnlyGitHub(find_token()), name, areas)

        if kind == "server":
            return self._look_at_server(target, name, areas)
        if kind in COMPANIES:
            return self._look_at_cloud(target, kind, name, areas)

        from .aws.readonly import ReadOnlyAWS
        from .aws.scan import explain
        from .aws.scan import scan as scan_aws

        confirmed = self.store.connection(target)["account"]
        aws = ReadOnlyAWS(name or None)
        try:
            account = aws.call("sts", aws.home_region, "get_caller_identity")["Account"]
        except Exception as error:
            skip = explain(error)
            raise RuntimeError(f"{skip.reason} {skip.how}".strip()) from error
        if account != confirmed:
            raise NotConnected(
                f"This login now opens account {account}, but {confirmed} was confirmed. Nothing was read. "
                "If the new account is right, a person should run: oortia connect aws" + (f" --profile {name}" if name else "")
            )
        seen, outcome = scan_aws(aws, account, regions, areas)
        if not areas or "deployments" in areas:
            outcome.not_checked.append(
                NotChecked("deployments", "Your code repository", "This check covered AWS only.", "Run: oortia connect github <owner>/<repo>")
            )
        return account, seen, outcome

    def _look_at_cloud(self, target: str, kind: str, name: str, areas: Any) -> tuple[str, list[str], Outcome]:
        from .cloud.checks import explain, scan

        confirmed = self.store.connection(target)["account"]
        try:
            cloud = company(kind).open(name)
            account = cloud.who()
        except Exception as error:
            skip = explain(error)
            raise RuntimeError(f"{skip.reason} {skip.how}".strip()) from error
        if account != confirmed:
            raise NotConnected(
                f"This login now opens the {cloud.label} {account}, but {confirmed} was confirmed. Nothing was read. "
                f"If the new one is right, a person should run: oortia connect {kind}" + (f" {name}" if name else "")
            )
        return account, [], scan(cloud, account, areas)

    def _look_at_server(self, target: str, name: str, areas: Any) -> tuple[str, list[str], Outcome]:
        from .scan import Skip
        from .server.checks import scan
        from .server.reader import ServerReader

        confirmed = self.store.connection(target)
        sudo = "sudo" in confirmed["detail"]
        reader = ServerReader(name, sudo, confirmed["key_file"])
        try:
            address = reader.address()
            if str(address) != confirmed["account"]:
                raise NotConnected(
                    f"The name {name} now leads to {address}, but {confirmed['account']} was confirmed. Nothing was read. "
                    f"If the new address is right, a person should run: oortia connect server {name}"
                )
            return str(address), [], scan(reader.read(), address, name, areas, asked_sudo=sudo)
        except Skip as skip:
            raise RuntimeError(f"{skip.reason} {skip.how}".strip()) from skip
