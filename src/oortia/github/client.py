"""The only door to GitHub. It can send GET requests to api.github.com and nothing else."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .. import __version__

API = "https://api.github.com"
REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")


class GitHubError(Exception):
    def __init__(self, status: int, path: str) -> None:
        super().__init__(f"GitHub answered {status} to {path}")
        self.status, self.path = status, path


class _SameHostOnly(urllib.request.HTTPRedirectHandler):
    """Following a redirect to another host would hand it the user's token."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith(API + "/"):
            raise GitHubError(code, "a redirect to another site, which was not followed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def find_token() -> str | None:
    """Use the login the user already has. It is never stored or shown."""
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(name):
            return os.environ[name]
    gh = shutil.which("gh")
    if gh:
        answer = subprocess.run(
            [gh, "auth", "token", "--hostname", "github.com"], capture_output=True, text=True, timeout=15, check=False
        )
        return answer.stdout.strip() or None
    return None


class ReadOnlyGitHub:
    def __init__(self, token: str | None = None) -> None:
        self._token = token
        self._open = urllib.request.build_opener(_SameHostOnly).open

    @property
    def signed_in(self) -> bool:
        return bool(self._token)

    def get(self, path: str, **query: Any) -> Any:
        if not path.startswith("/") or ".." in path:
            raise ValueError("a GitHub path must be absolute")
        url = API + urllib.parse.quote(path, safe="/") + ("?" + urllib.parse.urlencode(query) if query else "")
        request = urllib.request.Request(url, method="GET")
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("X-GitHub-Api-Version", "2022-11-28")
        request.add_header("User-Agent", f"oortia/{__version__}")
        if self._token:
            request.add_header("Authorization", f"Bearer {self._token}")
        try:
            with self._open(request, timeout=20) as answer:
                return json.load(answer)
        except urllib.error.HTTPError as error:
            raise GitHubError(error.code, path) from None

    def list(self, path: str, limit: int = 300, **query: Any) -> list[Any]:
        found: list[Any] = []
        for page in range(1, limit // 100 + 1):
            batch = self.get(path, per_page=100, page=page, **query)
            found += batch
            if len(batch) < 100:
                break
        return found
