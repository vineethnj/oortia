"""One SQLite file on the user's computer: connections, scans, dismissed findings and the record.

The record is a chain: each entry includes a fingerprint of the one before it, so an edited or
deleted entry in the middle shows up in `oortia log --verify`. Someone who can write to the file
could still rebuild the whole chain, so this shows tampering, it does not prevent it.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .redact import clean, redact

_SCHEMA = """
CREATE TABLE IF NOT EXISTS connections(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, account TEXT NOT NULL, detail TEXT NOT NULL, confirmed TEXT NOT NULL,
  key_file TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS scans(
  id TEXT PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL, started REAL NOT NULL,
  error TEXT NOT NULL DEFAULT '', report TEXT);
CREATE TABLE IF NOT EXISTS dismissed(finding TEXT PRIMARY KEY, reason TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS record(
  seq INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL,
  previous TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS keys(name TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, made TEXT NOT NULL, used TEXT NOT NULL DEFAULT '');
"""

#: How many finished checks of one account are kept.
KEEP = 60

#: A scan still "running" after this long belongs to a process that has gone away.
STALE_SECONDS = 30 * 60


def home() -> Path:
    return Path(os.environ.get("OORTIA_HOME") or Path.home() / ".oortia")


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _digest(seq: int, at: str, kind: str, data: str, previous: str) -> str:
    return hashlib.sha256(json.dumps([seq, at, kind, data, previous]).encode()).hexdigest()


class Store:
    def __init__(self, folder: Path | None = None) -> None:
        folder = folder or home()
        folder.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            folder.chmod(0o700)
        self.path = folder / "oortia.db"
        with self._open() as db:
            db.executescript(_SCHEMA)

    @contextmanager
    def _open(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    # Connections

    def confirm(self, id: str, kind: str, account: str, detail: str, key_file: str = "") -> None:
        """key_file is only the place of an SSH key on this computer. The key itself is never read or stored."""
        row = (id, kind, account, clean(redact(detail)), now(), key_file)
        with self._open() as db:
            db.execute("INSERT OR REPLACE INTO connections VALUES(?,?,?,?,?,?)", row)
        self.log("connected", {"connection": id, "account": account})

    def connection(self, id: str) -> dict[str, Any] | None:
        with self._open() as db:
            row = db.execute("SELECT * FROM connections WHERE id=?", (id,)).fetchone()
        return dict(row) if row else None

    def connections(self) -> list[dict[str, Any]]:
        with self._open() as db:
            return [dict(r) for r in db.execute("SELECT * FROM connections ORDER BY id")]

    def forget(self, id: str) -> bool:
        with self._open() as db:
            gone = db.execute("DELETE FROM connections WHERE id=?", (id,)).rowcount > 0
        if gone:
            self.log("disconnected", {"connection": id})
        return gone

    # Scans

    def start_scan(self, id: str, target: str) -> None:
        with self._open() as db:
            db.execute("INSERT INTO scans(id,target,status,started) VALUES(?,?,'running',?)", (id, target, time.time()))
        self.log("check started", {"scan": id, "target": target})

    def finish_scan(self, id: str, report: dict[str, Any] | None, error: str = "") -> None:
        status = "failed" if error else "done"
        with self._open() as db:
            db.execute(
                "UPDATE scans SET status=?, error=?, report=? WHERE id=?",
                (status, clean(redact(error), 600), json.dumps(report) if report else None, id),
            )
            db.execute(
                "DELETE FROM scans WHERE target=(SELECT target FROM scans WHERE id=?1) AND status<>'running' AND id NOT IN "
                "(SELECT id FROM scans WHERE target=(SELECT target FROM scans WHERE id=?1) ORDER BY started DESC, rowid DESC LIMIT ?2)",
                (id, KEEP),
            )
        self.log(f"check {status}", {"scan": id, "problems": len(report["findings"]) if report else None})

    def last_scan(self, target: str) -> dict[str, Any] | None:
        """When this was last checked, and how that went. Without the report."""
        what = "id, status, started, error, json_array_length(report, '$.findings') AS problems"
        sql = f"SELECT {what} FROM scans WHERE target=? ORDER BY started DESC, rowid DESC LIMIT 1"  # noqa: S608 - fixed text
        with self._open() as db:
            row = db.execute(sql, (target,)).fetchone()
        return dict(row) if row else None

    def scan(self, id: str | None = None) -> dict[str, Any] | None:
        """One scan, or the newest."""
        sql, args = "SELECT * FROM scans ORDER BY started DESC, rowid DESC LIMIT 1", ()
        if id:
            sql, args = "SELECT * FROM scans WHERE id=?", (id,)
        with self._open() as db:
            row = db.execute(sql, args).fetchone()
        if not row:
            return None
        found = dict(row)
        found["report"] = json.loads(found["report"]) if found["report"] else None
        if found["status"] == "running" and time.time() - found["started"] > STALE_SECONDS:
            found["status"], found["error"] = "failed", "The check was interrupted. Start it again."
        return found

    # Keys of a team that shares one address. Only fingerprints are stored.

    def add_key(self, name: str) -> str:
        key = "oortia_" + secrets.token_urlsafe(32)
        with self._open() as db:
            db.execute("INSERT OR REPLACE INTO keys(name, hash, made) VALUES(?,?,?)", (name, hashlib.sha256(key.encode()).hexdigest(), now()))
        self.log("key made", {"for": name})
        return key

    def remove_key(self, name: str) -> bool:
        with self._open() as db:
            gone = db.execute("DELETE FROM keys WHERE name=?", (name,)).rowcount > 0
        if gone:
            self.log("key removed", {"for": name})
        return gone

    def keys(self) -> list[dict[str, Any]]:
        with self._open() as db:
            return [dict(r) for r in db.execute("SELECT name, made, used FROM keys ORDER BY name")]

    def key_owner(self, key: str) -> str:
        """Whose key this is, or nothing. The key is long and random, so its fingerprint can be looked up directly."""
        with self._open() as db:
            row = db.execute("SELECT name, used FROM keys WHERE hash=?", (hashlib.sha256(key.encode()).hexdigest(),)).fetchone()
            if row and row["used"] != (today := now()[:10]):
                db.execute("UPDATE keys SET used=? WHERE name=?", (today, row["name"]))
        return row["name"] if row else ""

    # Dismissed findings

    def dismiss(self, finding: str, reason: str) -> None:
        with self._open() as db:
            db.execute("INSERT OR REPLACE INTO dismissed VALUES(?,?,?)", (finding, clean(redact(reason)), now()))
        self.log("dismissed", {"finding": finding, "reason": reason})

    def restore(self, finding: str) -> bool:
        with self._open() as db:
            gone = db.execute("DELETE FROM dismissed WHERE finding=?", (finding,)).rowcount > 0
        if gone:
            self.log("restored", {"finding": finding})
        return gone

    def dismissed(self) -> dict[str, str]:
        with self._open() as db:
            return {r["finding"]: r["reason"] for r in db.execute("SELECT * FROM dismissed")}

    # The record

    def log(self, kind: str, data: dict[str, Any]) -> None:
        body = json.dumps({k: clean(redact(v), 500) if isinstance(v, str) else v for k, v in data.items()}, sort_keys=True)
        with self._open() as db:
            db.execute("BEGIN IMMEDIATE")  # hooks can run at the same time; keep one chain
            last = db.execute("SELECT seq, hash FROM record ORDER BY seq DESC LIMIT 1").fetchone()
            seq, previous = (last["seq"] + 1, last["hash"]) if last else (1, "")
            at = now()
            db.execute(
                "INSERT INTO record VALUES(?,?,?,?,?,?)",
                (seq, at, kind, body, previous, _digest(seq, at, kind, body, previous)),
            )
            db.execute("COMMIT")

    def record(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._open() as db:
            rows = db.execute("SELECT * FROM record ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
        return [{"seq": r["seq"], "at": r["at"], "kind": r["kind"], **json.loads(r["data"])} for r in reversed(rows)]

    def verify(self) -> tuple[bool, str]:
        previous, expected = "", 1
        with self._open() as db:
            for r in db.execute("SELECT * FROM record ORDER BY seq"):
                intact = r["hash"] == _digest(r["seq"], r["at"], r["kind"], r["data"], r["previous"])
                if r["seq"] != expected or r["previous"] != previous or not intact:
                    return False, f"The record was changed at or just before entry {expected}."
                previous, expected = r["hash"], expected + 1
        return True, f"All {expected - 1} entries are intact."
