"""The only way out to a cloud company. Every address it may open is on a list, and everything else is refused here.

Reading is not always harmless: some companies hand out passwords and keys to a plain GET. So the rule is
not "only GET". It is "only these exact addresses".
"""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Callable, Mapping
from typing import Any

from .. import __version__
from ..scan import Skip

MAX_BYTES = 40_000_000


class NotAllowed(Exception):
    """OORTIA itself tried to open something that is not on its list. This is a bug, never a setting."""


class Refused(Exception):
    def __init__(self, status: int, path: str, code: str = "", message: str = "") -> None:
        super().__init__(f"{status} for {path}")
        self.status, self.path, self.code, self.message = status, path, code, message


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect could carry the login to another computer."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused(code, req.full_url.split("?")[0], "redirect", "It pointed to another address, which was not followed.")


def _error_text(raw: bytes) -> tuple[str, str]:
    """The company's own error code and message, wherever it keeps them."""
    try:
        answer = json.loads(raw)
    except ValueError:
        return "", ""
    if not isinstance(answer, dict):
        return "", ""
    error = answer.get("error")
    inner = error if isinstance(error, dict) else answer
    reasons = [d.get("reason", "") for d in inner.get("details") or [] if isinstance(d, dict)]
    reasons += [e.get("reason", "") for e in inner.get("errors") or [] if isinstance(e, dict)]
    code = next((r for r in reasons if r), "") or inner.get("code") or inner.get("status") or inner.get("id") or inner.get("class") or ""
    return str(code), str(inner.get("message") or "")


class Door:
    """`reads` holds patterns of whole paths, such as r"/v1/servers". `questions` are the few reads that must be sent as POST."""

    def __init__(
        self,
        home: str,
        reads: tuple[str, ...],
        headers: Callable[[str], Mapping[str, str]],
        questions: tuple[str, ...] = (),
        opener: Any = None,
        per_minute: int = 0,
    ) -> None:
        if not home.startswith("https://"):
            raise NotAllowed("only https is used")
        self.home = home
        self._reads = [re.compile(p) for p in reads]
        self._questions = [re.compile(p) for p in questions]
        self._headers = headers
        self._open = opener or urllib.request.build_opener(_NoRedirects).open
        self._per_minute, self._sent, self._turn = per_minute, deque(maxlen=per_minute or 1), threading.Lock()

    def _wait_for_a_turn(self) -> None:
        """Some companies block an address that asks too often."""
        if self._per_minute:
            with self._turn:
                if len(self._sent) == self._per_minute and (left := self._sent[0] + 60 - time.monotonic()) > 0:
                    time.sleep(left)
                self._sent.append(time.monotonic())

    def get(self, path: str, **query: Any) -> Any:
        return self._send("GET", path, query, None)

    def ask(self, path: str, body: Any, **query: Any) -> Any:
        return self._send("POST", path, query, body)

    def _send(self, method: str, path: str, query: dict[str, Any], body: Any) -> Any:
        allowed = self._reads if method == "GET" else self._questions
        plain = urllib.parse.unquote(path)
        if ".." in plain or re.search(r"[\s?#\\]|//", plain) or not any(p.fullmatch(plain) for p in allowed):
            raise NotAllowed(f"{method} {plain[:200]} is not on OORTIA's list")
        url = self.home + path + ("?" + urllib.parse.urlencode(query, doseq=True) if query else "")
        for attempt in (1, 2, 3):
            self._wait_for_a_turn()
            request = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode())  # noqa: S310 - https, see above
            request.add_header("Accept", "application/json")
            request.add_header("User-Agent", f"oortia/{__version__}")
            if body is not None:
                request.add_header("Content-Type", "application/json")
            for name, value in self._headers(url).items():
                request.add_header(name, value)
            try:
                with self._open(request, timeout=30) as answer:
                    raw = answer.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES:
                    raise Skip("The answer was too large to read.")
                return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as error:
                wait = str(error.headers.get("Retry-After", "")) if error.headers else ""
                if error.code in (429, 502, 503, 504) and attempt < 3:
                    time.sleep(min(int(wait), 60) if wait.isdigit() else attempt)
                    continue
                raise Refused(error.code, plain, *_error_text(error.read(20_000))) from None
            except (TimeoutError, urllib.error.URLError) as error:
                if attempt < 3:
                    continue
                raise Skip(f"{urllib.parse.urlsplit(url).hostname} could not be reached.", "Check the internet connection, then repeat.") from error
            except ValueError:
                raise Skip("The answer was not in the expected format.") from None
        raise AssertionError("unreachable")
