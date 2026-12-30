"""Keeps secrets and hidden instructions out of everything OORTIA prints, stores or returns.

Two separate jobs:
  redact()  removes passwords and keys.
  clean()   makes text written by other people safe to show: no control characters, no hidden
            characters, no line breaks, and a length limit.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

MASK = "[removed]"

#: Formats that identify a secret on their own, whatever is around them.
KNOWN_SECRETS: dict[str, re.Pattern[str]] = {
    "private key": re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S
    ),
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    "GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"),
    "Slack token": re.compile(r"\bxox[abeoprs]-[A-Za-z0-9\-]{10,}"),
    "Slack webhook": re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    "Stripe key": re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    "Google API key": re.compile(r"\bAIza[A-Za-z0-9_\-]{35}"),
    "AI provider key": re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
    "PyPI token": re.compile(r"\bpypi-[A-Za-z0-9_\-]{40,}"),
    "npm token": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    "OORTIA team key": re.compile(r"\boortia_[A-Za-z0-9_\-]{40,}"),
    "signed web token": re.compile(r"\beyJ[A-Za-z0-9_\-]{8,2000}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
}

_URL_PASSWORD = re.compile(r"(\b[a-z][a-z0-9+.\-]{0,30}://[^\s:/@]*:)([^\s@/]+)(@)", re.I)
_BEARER = re.compile(r"\b(bearer|basic)\s+([A-Za-z0-9._~+/\-]{12,}=*)", re.I)
_NAMED = re.compile(
    r"""((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|
        credentials?)[a-z0-9_\-]{0,60}["']?\s*(?:=|:(?!//))\s*|
        --?(?:password|master-user-password|secret|token|api-key|secret-string)(?:\s+|=))
        (["']?)([^\s"',;}]{6,})\2""",
    re.I | re.X,
)

#: Setting names that usually hold a secret.
SECRET_NAME = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|PASSPHRASE|PWD|SECRET|TOKEN|CREDENTIALS?|"
    r"(?:PRIVATE|ACCESS|ENCRYPTION|SIGNING|MASTER|SESSION|AUTH|ACCOUNT|LICEN[CS]E)_?KEY)(?:$|_)"
    r"|API_?KEY(?:$|_)|(?:^|_)PASS$",
    re.I,
)
#: These only say where the secret is, or are no secret at all.
_NOT_THE_SECRET = re.compile(r"arn:|https?://|/|<|\{\{|\$[{(]|projects/[^/]+/secrets/|(?:true|false)$", re.I)
_NAMES_A_PLACE = ("_ARN", "_NAME", "_ID", "_PATH", "_FILE", "_URL", "_URI")


def redact(text: str) -> str:
    """Remove anything that looks like a secret. Prefers removing too much to too little."""
    if not text:
        return text
    for pattern in KNOWN_SECRETS.values():
        text = pattern.sub(MASK, text)
    text = _URL_PASSWORD.sub(rf"\1{MASK}\3", text)
    text = _BEARER.sub(rf"\1 {MASK}", text)
    return _NAMED.sub(lambda m: m.group(0) if m.group(3) == MASK else f"{m.group(1)}{MASK}", text)


def secret_kind(value: str) -> str | None:
    """The kind of secret this value is, if its format gives it away."""
    for kind, pattern in KNOWN_SECRETS.items():
        if pattern.search(value):
            return kind
    return None


def settings_with_secrets(settings: Iterable[tuple[str, str]]) -> tuple[int, list[str]]:
    """How many settings of a program hold a secret, and the proof. The proof has names in it and never a value.

    The second part is empty if there are none. It says "holds" when the value itself gives it away.
    """
    known: dict[str, str] = {}
    guessed: set[str] = set()
    for name, value in settings:
        if kind := secret_kind(value):
            known[name] = f"a value in the format of {'an' if kind[0] in 'AEIOaeio' else 'a'} {kind}"
        elif (address := _URL_PASSWORD.search(value)) and not re.match(r"[$<{%*]", address.group(2)):
            known[name] = "an address with a password inside"
        elif SECRET_NAME.search(name) and len(value) >= 8 and not _NOT_THE_SECRET.match(value) and not name.upper().endswith(_NAMES_A_PLACE):
            guessed.add(name)
    names = sorted(guessed - set(known))
    proof = [f"{name} holds {what}" for name, what in sorted(known.items())]
    proof += [f"By their names, these look like secrets ({', '.join(names[i : i + 8])})" for i in range(0, len(names), 8)]
    return len(known) + len(names), proof


def replace_them(proof: list[str], store: str) -> str:
    """The fix for secrets in settings."""
    fix = f"Move them to {store}. Then replace each secret with a new one, because old versions of the program keep the old value."
    if re.search(r"(?:ENCRYPT|MASTER)\w{0,60}KEY", " ".join(proof), re.I):
        fix += " Be careful with the key that locks data: what was locked with the old key cannot be opened with a new one."
    return fix


def mask_key(key_id: str) -> str:
    """AKIAIOSFODNN7EXAMPLE -> AKIA...MPLE: enough to find it, not enough to use it."""
    return f"{key_id[:4]}...{key_id[-4:]}" if len(key_id) > 8 else MASK


def clean(text: str, limit: int = 200) -> str:
    """One safe line. Drops control, invisible and direction-changing characters."""
    out = []
    for ch in str(text):
        category = unicodedata.category(ch)
        if ch in "\n\r\t" or category in ("Zl", "Zp"):
            out.append(" ")
        elif category[0] != "C":
            out.append(ch)
    line = re.sub(r" {2,}", " ", "".join(out)).strip()
    return line if len(line) <= limit else line[: limit - 3].rstrip() + "..."
