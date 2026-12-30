"""Finds the login the person already has, in the places where each company's own tool keeps it.

Nothing here is stored, printed or logged. A key goes from its place into one request header.
"""

from __future__ import annotations

import configparser
import hashlib
import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

from ..scan import Skip


def variable(*names: str) -> str:
    return next((value for name in names if (value := os.environ.get(name, "").strip())), "")


def fingerprint(secret: str) -> str:
    """Tells two logins apart, for companies that do not say whose key it is. It cannot be turned back."""
    return hashlib.sha256(b"oortia login:" + secret.encode()).hexdigest()[:10]


def ask(program: str, *words: str) -> str:
    """Runs one fixed command of the company's own tool, such as `gcloud auth print-access-token`."""
    found = shutil.which(program)
    if not found:
        raise Skip(f"The program {program} was not found on this computer.", f"Install {program} and sign in with it, then repeat.")
    quiet = {"CLOUDSDK_CORE_DISABLE_PROMPTS": "1", "AZURE_CORE_NO_COLOR": "1", "AZURE_CORE_COLLECT_TELEMETRY": "0"}
    try:
        done = subprocess.run([found, *words], capture_output=True, text=True, timeout=60, check=False, env=os.environ | quiet, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise Skip(f"{program} did not answer in time.", "Repeat the check.") from None
    if done.returncode or not done.stdout.strip():
        how = {"gcloud": "gcloud auth login", "az": "az login"}.get(program, f"{program} --help")
        raise Skip(f"{program} has no working login.", f"Run: {how}")
    return done.stdout.strip()


def _folders(name: str) -> list[Path]:
    home = Path.home()
    places = [Path(os.environ["XDG_CONFIG_HOME"]) / name] if os.environ.get("XDG_CONFIG_HOME") else []
    places += [Path(os.environ["APPDATA"]) / name] if os.environ.get("APPDATA") else []
    return [*places, home / ".config" / name, home / "Library" / "Application Support" / name]


def _read(*files: Path) -> str:
    for file in files:
        try:
            return file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
    return ""


def _yaml_value(text: str, name: str) -> str:
    """One top-level "name: value" line. OORTIA does not need the rest of the file."""
    found = re.search(rf"^{re.escape(name)}:[ \t]*[\"']?([^\s\"'#]+)", text, re.M)
    return found.group(1) if found else ""


def hetzner() -> str:
    if token := variable("HCLOUD_TOKEN"):
        return token
    try:
        settings = tomllib.loads(_read(*(f / "cli.toml" for f in _folders("hcloud"))))
    except tomllib.TOMLDecodeError:
        settings = {}
    wanted = os.environ.get("HCLOUD_CONTEXT") or settings.get("active_context")
    return next((c.get("token", "") for c in settings.get("contexts") or [] if c.get("name") == wanted), "")


def digitalocean() -> str:
    return variable("DIGITALOCEAN_ACCESS_TOKEN", "DIGITALOCEAN_TOKEN") or _yaml_value(_read(*(f / "config.yaml" for f in _folders("doctl"))), "access-token")


def hostinger() -> str:
    return variable("HOSTINGER_API_TOKEN") or _yaml_value(_read(Path.home() / ".hostinger.yaml"), "api_token")


def ovh() -> dict[str, str]:
    """The names and places that OVH's own library uses."""
    file = configparser.RawConfigParser()
    try:
        file.read([Path("/etc/ovh.conf"), Path.home() / ".ovh.conf"], encoding="utf-8")
    except (configparser.Error, UnicodeDecodeError):
        pass
    place = variable("OVH_ENDPOINT") or file.get("default", "endpoint", fallback="ovh-eu")
    names = ("application_key", "application_secret", "consumer_key")
    found = {n: variable(f"OVH_{n.upper()}") or file.get(place, n, fallback="") for n in names}
    return found | {"endpoint": place} if all(found.values()) else {}


def google_token() -> str:
    return variable("CLOUDSDK_AUTH_ACCESS_TOKEN") or ask("gcloud", "auth", "print-access-token").splitlines()[-1].strip()


def azure(subscription: str = "") -> tuple[str, str]:
    """(token, subscription id)"""
    words = ["account", "get-access-token", "--resource", "https://management.azure.com/", "--output", "json"]
    try:
        answer = json.loads(ask("az", *words, *(["--subscription", subscription] if subscription else [])))
        return answer["accessToken"], answer["subscription"]
    except (ValueError, KeyError):
        raise Skip("az gave an answer OORTIA does not understand.", "Run: az login") from None
