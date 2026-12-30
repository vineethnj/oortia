"""Runs checks and keeps the books honest: a check that could not finish is never counted as healthy."""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .models import Finding, NotChecked


@dataclass(frozen=True)
class Check:
    id: str
    area: str
    looks_for: str
    run: Callable[[Any], Iterable[Finding]]
    everywhere: bool = True  # once per region, or once per account


class Registry:
    def __init__(self) -> None:
        self.checks: list[Check] = []

    def check(self, id: str, area: str, looks_for: str, everywhere: bool = True):
        def add(fn: Callable[[Any], Iterator[Finding]]):
            self.checks.append(Check(id, area, looks_for, fn, everywhere))
            return fn

        return add


class Skip(Exception):
    """Raised by a check that cannot look, with the reason and how to fix it."""

    def __init__(self, reason: str, how: str = "") -> None:
        super().__init__(reason)
        self.reason, self.how = reason, how


@dataclass
class Outcome:
    findings: list[Finding] = field(default_factory=list)
    not_checked: list[NotChecked] = field(default_factory=list)
    run: Counter = field(default_factory=Counter)
    total: Counter = field(default_factory=Counter)


class Gaps:
    """Notes about single items that could not be read, kept apart for each running check."""

    region = "global"

    def __init__(self) -> None:
        self._notes: dict[int, list[NotChecked]] = {}  # one check runs on one thread at a time

    def note(self, gap: NotChecked) -> None:
        self._notes.setdefault(threading.get_ident(), []).append(gap)

    def take_gaps(self) -> list[NotChecked]:
        return self._notes.pop(threading.get_ident(), [])


class Memo:
    """Shares one answer between checks that ask the same question, errors included."""

    def __init__(self) -> None:
        self._answers: dict[Any, Future] = {}
        self._lock = threading.Lock()

    def get(self, key: Any, fetch: Callable[[], Any]) -> Any:
        with self._lock:
            answer = self._answers.get(key)
            mine = answer is None
            if mine:
                answer = self._answers[key] = Future()
        if mine:
            try:
                answer.set_result(fetch())
            except BaseException as error:  # noqa: BLE001 - everyone waiting for this answer must get the error
                answer.set_exception(error)
        return answer.result()


def run_checks(
    jobs: list[tuple[Check, Any]], explain: Callable[[Exception], Skip], workers: int = 16
) -> Outcome:
    """Run every (check, context) pair. `explain` turns an SDK error into a plain reason."""
    outcome = Outcome()
    failed: dict[tuple[str, str, str], list[str]] = {}  # (check, reason, how) -> regions
    by_id = {check.id: check for check, _ in jobs}

    def one(job: tuple[Check, Any]) -> tuple[Check, Any, list[Finding], list[NotChecked], Skip | None]:
        check, context = job
        found: list[Finding] = []
        try:
            for finding in check.run(context):  # keep what was found before a failure
                found.append(finding)
            return check, context, found, context.take_gaps(), None
        except Exception as error:  # noqa: BLE001 - every failure must be reported, not hidden
            return check, context, found, context.take_gaps(), explain(error)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for check, context, found, gaps, skip in pool.map(one, jobs):
            outcome.findings += found
            outcome.not_checked += gaps
            if skip:
                failed.setdefault((check.id, skip.reason, skip.how), []).append(context.region)

    for check in by_id.values():
        outcome.total[check.area] += 1
        if not any(key[0] == check.id for key in failed):
            outcome.run[check.area] += 1
    for (check_id, reason, how), regions in failed.items():
        check = by_id[check_id]
        where = ", ".join(sorted(set(regions))[:4]) + (f" and {len(set(regions)) - 4} more" if len(set(regions)) > 4 else "")
        outcome.not_checked.append(NotChecked(check.area, check.looks_for, reason, how, where))
    return outcome


def days_between(then: datetime, now: datetime) -> int:
    return (now - then).days
