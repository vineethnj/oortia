"""Reads one Linux server over SSH, with the login the person already has.

An SSH login can do anything, so the limit is here: OORTIA sends one fixed script, written below.
No name, setting or AI text is ever put into it. The script only reads and makes no files of its own.
Linux still writes its usual log lines, for example that someone signed in. Every program the script
may start is listed in PROGRAMS, which the tests check against the script.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ..scan import Skip

HOST = re.compile(r"^(?:[A-Za-z_][\w.-]{0,31}@)?[A-Za-z0-9](?:[\w.-]{0,252}[A-Za-z0-9])?(?::\d{1,5})?$")
OPTIONS = [
    "BatchMode=yes",  # never ask for a password
    "StrictHostKeyChecking=yes",  # never trust a server the person has not trusted already
    "ConnectTimeout=12", "ServerAliveInterval=10", "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes",
    "PermitLocalCommand=no", "RemoteCommand=none", "RequestTTY=no", "UpdateHostKeys=no", "ControlMaster=no",
]  # fmt: skip

#: name -> what to run. "ROOT" becomes `sudo -n` when the person allowed it, and nothing otherwise. "$T" is a time
#: limit. It stands before each command that can hang, because it does not stop a program that another one started.
PARTS: dict[str, str] = {
    "system": "cat /etc/os-release; echo KERNEL=$(uname -s); echo HOST=$(uname -n); echo ID_USER=$(id -u); echo SUDO=$(ROOT id -u); "
    "for t in apt-get dnf apk systemctl docker journalctl; do command -v $t >/dev/null && printf '%s ' $t; done | sed 's/^/TOOLS=/'",
    "uptime": "cat /proc/uptime /proc/loadavg; grep -c ^processor /proc/cpuinfo",
    "memory": "grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo",
    "disk": "$T df -P -k -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null || { [ $? -lt 124 ] && $T df -P -k; }",
    "inodes": "$T df -P -i 2>/dev/null",
    "listening": "ROOT ss -H -tlnp 2>/dev/null || ss -H -tln 2>/dev/null || netstat -tln",
    "sshd": "ROOT $(command -v sshd || echo /usr/sbin/sshd) -T 2>/dev/null",
    "sshd_files": "for f in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do [ -e \"$f\" ] || continue; echo \"FILE $f\"; "
    "[ -r \"$f\" ] || { echo UNREADABLE; continue; }; grep -hiE '^[[:space:]]*(match|include|passwordauthentication|kbdinteractiveauthentication|"
    "permitrootlogin|permitemptypasswords|usepam|authenticationmethods)[[:space:]]' \"$f\"; done",
    "firewall": "ROOT ufw status 2>/dev/null | head -n 1; ROOT firewall-cmd --state 2>/dev/null; "
    "ROOT nft list ruleset 2>/dev/null | grep -cE 'hook input'; ROOT nft list ruleset 2>/dev/null | grep -E 'hook input|drop|reject' | head -n 40; "
    "ROOT iptables -S INPUT 2>/dev/null",
    "accounts": "awk -F: '$3 == 0 {print $1}' /etc/passwd",
    "empty_passwords": "ROOT awk -F: '$2 == \"\" {print $1} END {if (NR) print \"DONE:\"}' /etc/shadow",
    "apt": "$T apt-get -s -o Debug::NoLocking=true -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o Dir::Log::Planner= upgrade 2>/dev/null | "
    "grep -E '^Inst|^[0-9]+ upgraded'; stat -c 'LISTS %Y' /var/lib/apt/lists; date '+NOW %s'; "
    "echo FILES $(ls /var/lib/apt/lists | grep -c Packages)",
    "apt_auto": "apt-config dump APT::Periodic::Unattended-Upgrade; command -v unattended-upgrade",
    "dnf": "ROOT dnf -q -C updateinfo list --security && echo DONE",
    "dnf_auto": "for u in dnf-automatic dnf-automatic-install dnf5-automatic; do echo $u $($T systemctl is-enabled $u.timer); done; "
    "grep -hE '^[[:space:]]*apply_updates' /etc/dnf/automatic.conf 2>/dev/null",
    "apk": "apk version -l '<'; echo FILES $(ls /var/cache/apk /lib/apk/db /etc/apk/cache | grep -c APKINDEX)",
    "restart": "[ -e /var/run/reboot-required ] && echo REQUIRED; "
    "ls /usr/share/update-notifier/notify-reboot-required /etc/kernel/postinst.d/unattended-upgrades 2>/dev/null | sed 's/.*/KNOWS/'; "
    "cat /var/run/reboot-required.pkgs 2>/dev/null; $T needs-restarting -r 2>/dev/null",
    "failed": "$T systemctl list-units --state=failed --no-legend --plain --no-pager && echo DONE",
    "containers": "ROOT docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}' && echo DONE",
    "certificate": "echo | $T openssl s_client -connect 127.0.0.1:443 2>/dev/null | openssl x509 -noout -subject -enddate 2>/dev/null",
    "certificate_files": "for f in $(ROOT find /etc/letsencrypt/live -maxdepth 2 -name cert.pem); do "
    "ROOT openssl x509 -in \"$f\" -noout -subject -enddate; done",
    "memory_killed": "{ ROOT journalctl -k --since=-7days --no-pager -q && echo DONE; } | "
    "awk '/Out of memory|oom-kill/ {n++} /^DONE$/ {ok = 1} END {print n + 0; if (ok) print \"DONE\"}'",
    "backup_tools": "ROOT grep -rhoiE '(restic|borg(matic)?|duplicity|duplicacy|rsnapshot|kopia|rclone|pg_dump(all)?|"
    "mysqldump|mariadb-dump|mongodump|"
    "pgbackrest|wal-g|barman|velero|autopostgresqlbackup|automysqlbackup|rdiff-backup|timeshift|proxmox-backup-client)' "
    "/etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /var/spool/cron /etc/periodic /etc/systemd/system 2>/dev/null | sort -u",
    "own_timers": "crontab -l 2>/dev/null | grep -oiE 'restic|borg|duplicity|kopia|rclone|pg_dump|mysqldump|mongodump' | sort -u",
    "databases": "ROOT ls -d /var/lib/postgresql/*/* /var/lib/pgsql/data /var/lib/mysql/mysql /var/lib/mongodb 2>/dev/null",
}  # fmt: skip
#: Every program the script may start. All of them only read when used as above.
PROGRAMS = {
    "apk", "apt-config", "apt-get", "awk", "cat", "command", "continue", "crontab", "date", "df",
    "dnf", "docker", "echo", "find", "firewall-cmd", "grep", "head", "id",
    "iptables", "journalctl", "ls", "needs-restarting", "netstat", "nft", "openssl", "sort", "ss", "sshd", "stat", "systemctl", "tail",
    "ufw", "uname", "[", "sed", "printf",
    "timeout", "true", "sh", "sudo",
}  # fmt: skip
VERSION = hashlib.sha256(repr(PARTS).encode()).hexdigest()[:12]  # tells an older copy of the script on a server apart


def script(root: bool, only: str = "") -> str:
    """The whole text sent to the server. Each answer line starts with "| ", so a server cannot fake a heading.

    Slow commands are stopped after 25 seconds, so that one broken disk does not stop the rest. Each part ends with "=" and a number,
    so that an answer that was cut off is never mistaken for a short one.
    """
    lines = [
        "LC_ALL=C; export LC_ALL; PATH=$PATH:/usr/sbin:/sbin; export PATH; exec 2>/dev/null",
        "T='timeout 25'; $T true || T=; export T",
        f"echo '@ version {VERSION}'",
    ]
    for name, body in PARTS.items():
        if only in ("", name):
            body = shlex.quote(body.replace("ROOT ", "sudo -n $T " if root else "$T "))
            lines.append(f"o=$( {{ sh -c {body} </dev/null; printf '\\n=%s\\n' $?; }} | head -c 60000 )")
            lines.append(f"echo '@ {name}'; printf '%s\\n' \"$o\" | sed 's/^/| /'")
    return "\n".join([*lines, "echo '@ end'"]) + "\n"


def parse(text: str) -> dict[str, list[str]]:
    """Heading -> its lines. A part that did not arrive whole is left out, which is not the same as empty."""
    parts: dict[str, list[str]] = {}
    name = ""
    for line in text.split("\n"):  # not splitlines(): other line marks inside an answer must not start a new line
        if line.startswith("@ "):
            name = line[2:].strip()
            parts[name] = []
        elif line.startswith("| ") and name in PARTS and line[2:].strip():
            parts[name].append(line[2:].rstrip())
    whole = {}
    for name, lines in parts.items():
        ended = re.fullmatch(r"=(\d+)", lines[-1]) if lines else None
        if name in PARTS and ended and int(ended.group(1)) not in (124, 137, 143):  # the numbers for "stopped after its time"
            whole[name] = lines[:-1]
    return whole


@dataclass
class Address:
    """Where a name really leads, after the person's own SSH settings are applied."""

    user: str
    host: str
    port: int
    direct: bool  # False when another server or program stands in between

    def __str__(self) -> str:
        return f"{self.user}@{self.host}" + (f":{self.port}" if self.port != 22 else "")


def key_file(typed: str) -> str:
    """The full path of an SSH key the person named. OORTIA hands the path to ssh and never opens the key."""
    path = Path(typed).expanduser().absolute()
    if not path.is_file():
        raise Skip(f"There is no key file at {path}.", "Check the name. Keys are usually in the folder .ssh in your home folder.")
    if path.suffix == ".pub":
        raise Skip("That is the public half of the key.", f"Use the file without .pub: {path.with_suffix('')}")
    if path.suffix == ".ppk":
        raise Skip("That key is in PuTTY's format, which ssh cannot read.", "Open it in PuTTYgen and choose Conversions, Export OpenSSH key.")
    return str(path)


@dataclass
class ServerReader:
    host: str
    root: bool = False
    key: str = ""
    _address: Address | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not HOST.match(self.host):
            raise ValueError(f"{self.host[:80]!r} is not a server name. Use a name from your SSH settings, or user@address.")

    def _command(self, *extra: str) -> list[str]:
        ssh = shutil.which("ssh")
        if not ssh:
            raise Skip("The ssh program was not found on this computer.", "Install OpenSSH, then try again.")
        settings = os.environ.get("OORTIA_SSH_CONFIG")
        name, _, port = self.host.partition(":")
        command = [ssh, *(["-F", settings] if settings else [])]
        for option in OPTIONS:
            command += ["-o", option]
        if self.key:
            command += ["-o", "IdentitiesOnly=yes", "-i", self.key.replace("%", "%%")]  # ssh gives % a meaning of its own
        return [*command, *(["-p", port] if port else []), *extra, "--", name]

    def _ssh(self, command: list[str], text: str, seconds: int) -> subprocess.CompletedProcess[bytes]:
        try:
            return subprocess.run(command, input=text.encode(), capture_output=True, timeout=seconds, check=False)
        except subprocess.TimeoutExpired as late:
            if late.stdout and b"@ sshd" in late.stdout:  # keep what did arrive; the rest is reported as not checked
                return subprocess.CompletedProcess(command, 0, late.stdout, b"")
            raise Skip("The server did not finish answering in time.", "Check that it is up and not overloaded, then repeat.") from None

    def address(self) -> Address:
        """Asks the local ssh program only. Nothing is sent to the server."""
        if not self._address:
            done = self._ssh(self._command("-G"), "", 20)
            found = dict(line.split(" ", 1) for line in done.stdout.decode("utf-8", "replace").splitlines() if " " in line)
            if done.returncode or "hostname" not in found:
                raise Skip("The SSH settings on this computer could not be read.", done.stderr.decode("utf-8", "replace").strip()[:200])
            through = [found.get(k, "none") for k in ("proxyjump", "proxycommand")]
            self._address = Address(found.get("user", ""), found["hostname"], int(found.get("port", 22)), all(t in ("none", "") for t in through))
        return self._address

    def read(self, only: str = "") -> dict[str, list[str]]:
        # ssh joins its arguments, and the server's own shell starts "sh -s", which runs the script it is sent.
        done = self._ssh([*self._command(), "sh -s"], script(self.root, only), 180)
        text = done.stdout.decode("utf-8", "replace")
        if "\n@ system" in f"\n{text}" and f"@ version {VERSION}\n" not in text:
            raise Skip("This login runs an older copy of OORTIA's reading script.", "Save the new one on the server. See: oortia policy server")
        parts = parse(text)
        if "system" not in parts:
            name, _, port = self.host.partition(":")
            words = ["ssh", *(["-i", f'"{self.key}"'] if self.key else []), *(["-p", port] if port else []), name]
            raise problem(done.stderr.decode("utf-8", "replace"), " ".join(words))
        return parts


def problem(error: str, ssh: str) -> Skip:
    """Turns an SSH error into what happened and what to do."""
    if re.search(r"Host key verification failed|No \S+ host key is known|REMOTE HOST IDENTIFICATION", error):
        if "IDENTIFICATION HAS CHANGED" in error:
            return Skip("The server's identity is not the one this computer remembers. This can be a reinstall, or someone in the middle.",
                        "Ask the hosting company whether the server was reinstalled before you trust it.")  # fmt: skip
        return Skip("This computer has never connected to that server, so its identity is not known.",
                    f"Connect once yourself and check the fingerprint: {ssh}")  # fmt: skip
    if re.search(r"UNPROTECTED PRIVATE KEY|bad permissions", error):
        return Skip("ssh does not use this key, because other people on this computer may read the file.", "Let only yourself read it, then try again.")
    if re.search(r"Load key .*(invalid format|error in libcrypto)", error):
        return Skip("ssh cannot read this key file.", "Check that it is the private key, in OpenSSH format.")
    if "Permission denied" in error or "Too many authentication failures" in error:
        return Skip("The server refused the login.", "OORTIA uses your SSH key and never asks for a password. If you sign in with a key file, add: "
                    f"--key <file>. If the key has a passphrase, load it first with ssh-add. Test it with: {ssh}")  # fmt: skip
    if re.search(r"Could not resolve|Name or service not known|not known", error):
        return Skip("No server with that name was found.", "Check the name or address.")
    if re.search(r"Connection refused", error):
        return Skip("The server could not be reached. The computer at that address is on, but SSH does not answer there.",
                    "Check that the SSH service runs, and whether it uses another port: <user>@<address>:<port>.")  # fmt: skip
    if re.search(r"timed out|No route|unreachable", error, re.I):
        return Skip("The server could not be reached. Nothing answered.",
                    "Look in the company's control panel: is it running, does it still have this address, and does its firewall "
                    "let your present internet address in for SSH?")  # fmt: skip
    return Skip("The server answered in a way OORTIA does not understand.", "OORTIA needs a Linux server with a normal shell.")
