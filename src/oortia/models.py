"""The shapes every check, report and caller shares."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

from .redact import clean, redact

SEVERITIES = ("critical", "high", "medium", "low")
CERTAINTIES = ("certain", "likely", "not sure")

#: The eight areas a cloud engineer covers. Every report says something about all eight.
AREAS: dict[str, str] = {
    "security": "Security",
    "backups": "Backups and recovery",
    "reliability": "Reliability",
    "cost": "Cost",
    "performance": "Performance",
    "deployments": "Deployments and Git",
    "upkeep": "Upkeep",
    "incidents": "Incidents",
}


@dataclass
class Finding:
    """One problem, with its proof. Text is cleaned and stripped of secrets on creation."""

    check: str
    area: str
    severity: str
    certainty: str
    title: str
    resource: str
    evidence: list[str]
    why: str
    fix: str
    undo: str = ""
    commands: list[str] = field(default_factory=list)
    region: str = "global"
    account: str = ""
    monthly_cost: float | None = None
    id: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")
        if self.certainty not in CERTAINTIES:
            raise ValueError(f"unknown certainty {self.certainty!r}")
        if self.area not in AREAS:
            raise ValueError(f"unknown area {self.area!r}")
        if not self.evidence:
            raise ValueError(f"{self.check} produced a finding without evidence")
        # The ID uses the raw resource so that it stays the same between runs.
        if not self.id:
            key = "|".join((self.check, self.account, self.region, self.resource))
            self.id = "f-" + hashlib.sha256(key.encode()).hexdigest()[:10]
        self.title = clean(redact(self.title))
        self.resource = clean(redact(self.resource))
        self.evidence = [clean(redact(e), 400) for e in self.evidence]
        self.why = clean(redact(self.why), 600)
        self.fix = clean(redact(self.fix), 600)
        self.undo = clean(redact(self.undo), 400)
        self.commands = [clean(redact(c), 600) for c in self.commands]

    @property
    def rank(self) -> tuple:
        return (
            SEVERITIES.index(self.severity),
            CERTAINTIES.index(self.certainty),
            -(self.monthly_cost or 0),
            self.check,
            self.resource,
        )


@dataclass
class NotChecked:
    """Something OORTIA could not look at. Never shown as healthy."""

    area: str
    what: str
    reason: str
    how: str = ""
    region: str = "global"

    def __post_init__(self) -> None:
        self.what = clean(redact(self.what))
        self.reason = clean(redact(self.reason), 400)
        self.how = clean(redact(self.how), 600)


@dataclass
class Report:
    id: str
    target: str
    account: str
    started: str
    finished: str
    regions: list[str]
    findings: list[Finding]
    not_checked: list[NotChecked]
    checks_run: dict[str, int]  # area -> checks that finished
    checks_total: dict[str, int]  # area -> checks that exist for this target
    version: str = ""

    def coverage(self) -> dict[str, str]:
        """checked / partly checked / not checked, for all eight areas."""
        gaps = {n.area for n in self.not_checked}
        result = {}
        for area in AREAS:
            total, run = self.checks_total.get(area, 0), self.checks_run.get(area, 0)
            if not total or not run:
                result[area] = "not checked"
            elif run < total or area in gaps:
                result[area] = "partly checked"
            else:
                result[area] = "checked"
        return result

    def groups(self, dismissed: set[str] | frozenset[str] = frozenset()) -> list[list[Finding]]:
        """Repeats of the same problem merged, worst first."""
        grouped: dict[tuple[str, str], list[Finding]] = {}
        for f in sorted(self.findings, key=lambda f: f.rank):
            if f.id not in dismissed:
                grouped.setdefault((f.check, f.severity), []).append(f)
        return sorted(
            grouped.values(),
            key=lambda g: (g[0].rank[0], g[0].rank[1], -sum(f.monthly_cost or 0 for f in g), g[0].check),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Report:
        data = dict(data)
        data["findings"] = [Finding(**f) for f in data["findings"]]
        data["not_checked"] = [NotChecked(**n) for n in data["not_checked"]]
        return cls(**data)
