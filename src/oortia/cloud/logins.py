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
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from ..here import SOURCE, in_docker
from ..scan import Skip
from .door import NoRedirects


def variable(*names: str) -> str:
    return next((value for name in names if (value := os.environ.get(name, "").strip())), "")


def fingerprint(secret: str) -> str:
    """Tells two logins apart, for companies that do not say whose key it is. It cannot be turned back."""
    return hashlib.sha256(b"oortia login:" + secret.encode()).hexdigest()[:10]


def ask(program: str, *words: str) -> str:
    """Runs one fixed command of the company's own tool, such as `gcloud auth print-access-token`."""
    found = shutil.which(program)
    if not found and in_docker():
        raise Skip("This container has no login for it.", f"How to give it one: {SOURCE.removeprefix('git+')}/blob/main/docs/docker.md")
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


#: These three places only hand out a short login. They never get anything else from OORTIA.
GOOGLE_DESK, GOOGLE_INSIDE = "https://oauth2.googleapis.com/token", "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
AZURE_DESK = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
_open = urllib.request.build_opener(NoRedirects).open


def _token(address: str, form: dict[str, str] | None = None, headers: dict[str, str] | None = None, wait: float = 20) -> str:
    """Swaps the login on this server for a short one. An error says why, and never repeats what was sent."""
    data = urllib.parse.urlencode(form).encode() if form else None
    try:
        with _open(urllib.request.Request(address, data, headers or {}), timeout=wait) as answer:
            return str(json.loads(answer.read(1_000_000))["access_token"])
    except urllib.error.HTTPError as error:
        raise Skip(f"The company refused this login (answer {error.code}).", "Make a new one, then repeat the check.") from None
    except (OSError, ValueError, KeyError, TypeError):
        raise Skip("The company's login desk did not answer.", "Repeat the check.") from None


def _google_file(path: str) -> str:
    """A login file, for servers without the gcloud program. Google's own tools use the same setting."""
    try:
        login = json.loads(Path(path).read_text(encoding="utf-8"))
        if login["type"] == "authorized_user":
            return _token(GOOGLE_DESK, {"grant_type": "refresh_token"} | {k: login[k] for k in ("client_id", "client_secret", "refresh_token")})
        if login["type"] == "service_account":
            import jwt

            now = int(time.time())
            claims = {"iss": login["client_email"], "scope": "https://www.googleapis.com/auth/cloud-platform", "aud": GOOGLE_DESK, "iat": now, "exp": now + 600}
            proof = jwt.encode(claims, login["private_key"], algorithm="RS256")
            return _token(GOOGLE_DESK, {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": proof})
    except Skip:
        raise
    except Exception:  # noqa: BLE001 - the text of the error could hold a part of the key
        raise Skip("The file named in GOOGLE_APPLICATION_CREDENTIALS cannot be read as a Google login.", "Make a new one, then repeat.") from None
    raise Skip("The file named in GOOGLE_APPLICATION_CREDENTIALS holds a kind of login that OORTIA does not know.", "Use a service account.")


def google_token() -> str:
    if token := variable("CLOUDSDK_AUTH_ACCESS_TOKEN"):
        return token
    if not shutil.which("gcloud"):
        if file := variable("GOOGLE_APPLICATION_CREDENTIALS"):
            return _google_file(file)
        try:  # a server at Google can ask the machine it runs on
            return _token(GOOGLE_INSIDE, headers={"Metadata-Flavor": "Google"}, wait=2)
        except Skip:
            pass
    return ask("gcloud", "auth", "print-access-token").splitlines()[-1].strip()


def google_project() -> str:
    return variable("CLOUDSDK_CORE_PROJECT", "GOOGLE_CLOUD_PROJECT") or ask("gcloud", "config", "get-value", "project").splitlines()[-1].strip()


def azure(subscription: str = "") -> tuple[str, str]:
    """(token, subscription id)"""
    tenant, app, secret = (variable(f"AZURE_{n}") for n in ("TENANT_ID", "CLIENT_ID", "CLIENT_SECRET"))
    if tenant and app and secret and not shutil.which("az"):
        if not (subscription := subscription or variable("AZURE_SUBSCRIPTION_ID")):
            raise Skip("Azure needs to know which subscription.", "Add its ID: oortia connect azure <subscription ID>")
        form = {"grant_type": "client_credentials", "client_id": app, "client_secret": secret, "scope": "https://management.azure.com/.default"}
        return _token(AZURE_DESK.format(tenant=urllib.parse.quote(tenant, safe="")), form), subscription
    words = ["account", "get-access-token", "--resource", "https://management.azure.com/", "--output", "json"]
    try:
        answer = json.loads(ask("az", *words, *(["--subscription", subscription] if subscription else [])))
        return answer["accessToken"], answer["subscription"]
    except (ValueError, KeyError):
        raise Skip("az gave an answer OORTIA does not understand.", "Run: az login") from None
