"""The server checks. They work on the text the reader brought back and never talk to the server themselves."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime
from typing import Any

from ..models import Finding, NotChecked
from ..scan import Gaps, Outcome, Registry, Skip, run_checks
from .lifetimes import ENDS
from .reader import Address

SERVER = Registry()
Found = Iterator[Finding]

DATABASES = {
    1433: "SQL Server", 1521: "Oracle", 2379: "etcd", 3306: "MySQL", 5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}  # fmt: skip
CONTROL = {23: "Telnet", 2375: "Docker", 10250: "Kubernetes"}
PRIVATE = {111: "RPC", 139: "Windows file sharing", 445: "Windows file sharing", 873: "rsync", 2049: "NFS file sharing", 3389: "Remote Desktop", 5601: "Kibana",
           5900: "VNC", 9092: "Kafka", 15672: "RabbitMQ"}  # fmt: skip


class Context(Gaps):
    def __init__(self, parts: dict[str, list[str]], address: Address, name: str, now: datetime,
                 probe: Callable[[int], bool | None], asked_sudo: bool) -> None:  # fmt: skip
        super().__init__()
        self.parts, self.address, self.name, self.now, self.probe, self.asked_sudo = parts, address, name, now, probe, asked_sudo
        self.about = dict(line.split("=", 1) for line in self.part("system") if "=" in line)
        self.about = {k: v.strip('"') for k, v in self.about.items()}
        self.root = "0" in (self.about.get("ID_USER"), self.about.get("SUDO"))
        self.tools = set(self.about.get("TOOLS", "").split())

    def part(self, name: str) -> list[str]:
        if name not in self.parts:
            raise Skip("The server did not finish this part in time.", "Repeat the check. If it stays, the server may be overloaded or a disk may hang.")
        return self.parts[name]

    def need_root(self) -> None:
        if not self.root and self.asked_sudo:
            raise Skip("This login may not use sudo without a password.", "See: oortia policy server, for a login that can only read.")
        if not self.root:
            raise Skip(
                "This login may not read that.",
                f"If the login may use sudo without a password, a person can run: oortia connect server {self.name} --sudo",
            )

    def finding(self, check: str, area: str, **fields: Any) -> Finding:
        return Finding(check=check, area=area, account=str(self.address), **fields)


def explain(error: Exception) -> Skip:
    return error if isinstance(error, Skip) else Skip(f"OORTIA hit an internal error ({type(error).__name__}). Please report this.")


def listening(ctx: Context) -> dict[int, tuple[bool, str]]:
    """port -> (open to other machines, program name)"""
    lines = ctx.part("listening")
    if not lines:
        raise Skip("The server has no tool that lists open ports.", "Install iproute2, which holds the ss command.")
    ports: dict[int, tuple[bool, str]] = {}
    for line in lines:
        words = line.split()
        match = re.match(r"^(.*):(\d+)$", words[3]) if len(words) > 3 else None
        if not match:
            continue
        address, port = match.group(1).strip("[]").split("%")[0], int(match.group(2))
        if address in ("*", "::", "0.0.0.0"):  # noqa: S104 - this reads an address, it does not open one
            wide = True
        else:
            try:
                wide = ipaddress.ip_address(address.removeprefix("::ffff:")).is_global
            except ValueError:
                wide = False
        program = re.search(r'\(\("([^"]+)"', line)
        old = ports.get(port, (False, ""))
        ports[port] = (old[0] or wide, old[1] or (program.group(1) if program else ""))
    return ports


@SERVER.check("server.open-service", "security", "Databases and control ports open to other machines")
def open_services(ctx: Context) -> Found:
    for port, (wide, program) in sorted(listening(ctx).items()):
        name = (DATABASES | CONTROL | PRIVATE).get(port)
        if not wide or not name:
            continue
        reached = ctx.probe(port)
        proof = [f"Port {port} listens on every address" + (f". The program is {program}" if program else "")]
        if reached:
            proof.append("This computer could connect to it from outside")
        elif reached is None:
            proof.append("Not tested from outside, because the server has a private address or is reached through another machine")
        else:
            proof.append("This computer could not connect, so a firewall on the way seems to stop it")
        worst = "critical" if port in DATABASES or port in CONTROL else "high"
        yield ctx.finding(
            "server.open-service", "security", severity=worst if reached else "medium" if reached is None else "low",
            certainty="certain" if reached is False else "likely",
            title=f"{name} ({port}) can be reached from outside the server" if reached else f"{name} ({port}) accepts connections from other machines",
            resource=f"port {port}", evidence=proof,
            why="Automated attackers try this port on every address, all day." if reached
            else "Only a firewall stands between this service and the network. One wrong rule exposes it.",
            fix="Make the service listen on 127.0.0.1 only, or let the firewall accept only the machines that need it.",
            undo="Put the old listen address back in the service's settings and restart it.",
            commands=[f"sudo ss -tlnp 'sport = :{port}'"],
        )  # fmt: skip


def login_settings(ctx: Context) -> tuple[dict[str, str], str]:
    """SSH server settings, and how sure we can be of them."""
    if full := ctx.part("sshd"):
        return {k.lower(): v.lower() for k, _, v in (line.partition(" ") for line in full)}, "certain"
    files: list[tuple[str, dict[str, str], bool]] = []
    for line in ctx.part("sshd_files"):
        if line.startswith("FILE "):
            files.append((line[5:], {}, False))
            inside_match = False
        elif line == "UNREADABLE":
            ctx.need_root()
        elif files:
            key, _, value = line.strip().partition(" ")
            inside_match = inside_match or key.lower() == "match"
            if key.lower() == "include":
                files[-1] = (*files[-1][:2], True)
            elif not inside_match:
                files[-1][1].setdefault(key.lower(), value.strip().lower())
    if not files:
        ctx.need_root()
        raise Skip("The SSH server's settings were not found.")
    main = files[-1]
    defaults = {"passwordauthentication": "yes", "permitrootlogin": "prohibit-password", "permitemptypasswords": "no", "kbdinteractiveauthentication": "yes"}
    settings = defaults | main[1]
    if main[2]:  # the extra files are read first, and the first value wins
        for _, values, _ in reversed(files[:-1]):
            settings |= values
    return settings, "likely"


@SERVER.check("server.password-login", "security", "SSH logins with only a password")
def password_login(ctx: Context) -> Found:
    settings, sure = login_settings(ctx)
    methods = settings.get("authenticationmethods", "any").split()
    if "any" not in methods and all("publickey" in m for m in methods):
        return  # a key is always needed, and the password only comes on top
    proof = ["The SSH setting PasswordAuthentication is yes"]
    if settings.get("passwordauthentication") != "yes":
        if settings.get("kbdinteractiveauthentication") != "yes" or settings.get("usepam") != "yes":
            return
        sure = "likely"  # it could also ask for a code from a phone
        proof = ["PasswordAuthentication is no, but KbdInteractiveAuthentication and UsePAM are yes, which also accepts passwords"]
    root = settings.get("permitrootlogin") == "yes"
    yield ctx.finding(
        "server.password-login", "security", severity="high" if root else "medium", certainty=sure,
        title="Anyone who guesses a password can sign in" + (" as root, with full control" if root else ""), resource="SSH server",
        evidence=[*proof, f"The SSH setting PermitRootLogin is {settings.get('permitrootlogin')}"],
        why="Robots try thousands of passwords against every server, every day.",
        fix="First make sure you can sign in with a key. "
        "Then set PasswordAuthentication and KbdInteractiveAuthentication to no and PermitRootLogin to prohibit-password, and reload SSH.",
        undo="Set PasswordAuthentication back to yes and reload SSH. Keep one session open while you change this.",
        commands=["sudo sshd -T | grep -E 'passwordauth|kbdinteractive|permitroot'"],
    )  # fmt: skip


@SERVER.check("server.empty-password", "security", "Accounts without a password")
def empty_passwords(ctx: Context) -> Found:
    ctx.need_root()
    names = ctx.part("empty_passwords")
    if "DONE:" not in names:
        raise Skip("The list of passwords could not be read.")
    if names := [n for n in names if n != "DONE:"]:
        try:
            remote = login_settings(ctx)[0].get("permitemptypasswords") == "yes"
        except Skip:  # another SSH server than OpenSSH
            remote = False
        yield ctx.finding(
            "server.empty-password", "security", severity="critical" if remote else "medium", certainty="certain",
            title="An account has an empty password" if len(names) == 1 else f"{len(names)} accounts have an empty password", resource="accounts",
            evidence=[f"No password is set for: {', '.join(names[:6])}", f"The SSH setting PermitEmptyPasswords is {'yes' if remote else 'no'}"],
            why="Anyone can sign in to them over SSH." if remote else "Anyone who gets into the server in another way can switch to these accounts.",
            fix="Lock each account, or give it a password.", undo="Unlock the account with: sudo passwd -u <name>",
            commands=["sudo passwd -l <name>"],
        )  # fmt: skip


@SERVER.check("server.extra-root", "security", "Other accounts with the same power as root")
def extra_root(ctx: Context) -> Found:
    if not ctx.part("accounts"):
        raise Skip("The list of accounts could not be read.")
    names = [n for n in ctx.part("accounts") if n != "root"]
    if names:
        yield ctx.finding(
            "server.extra-root", "security", severity="high", certainty="certain",
            title=f"{', '.join(names[:4])} has the same power as root", resource="accounts",
            evidence=[f"User number 0 belongs to root and also to: {', '.join(names[:4])}"],
            why="A second root account is a common way for attackers to keep access. It is rarely made on purpose.",
            fix="Find out who made it. If nobody can explain it, treat the server as broken into.",
            undo="Nothing to undo: this step only looks.", commands=["sudo grep ':0:' /etc/passwd", "sudo last -n 30"],
        )  # fmt: skip


@SERVER.check("server.no-firewall", "security", "A firewall inside the server")
def firewall(ctx: Context) -> Found:
    ctx.need_root()
    text = "\n".join(ctx.part("firewall"))
    on = (
        re.search(r"^Status: active|^running$|hook input.*policy drop|^-P INPUT DROP|^-A INPUT( -m comment --comment \S+)? -j (DROP|REJECT)", text, re.M)
        or re.search(r"^\s*(counter( packets \d+ bytes \d+)? )?(drop|reject)\b", text, re.M)
    )  # fmt: skip
    if not on:
        yield ctx.finding(
            "server.no-firewall", "security", severity="medium", certainty="likely", title="No firewall is switched on inside the server",
            resource="firewall", evidence=["ufw, firewalld, nftables and iptables do not block anything that comes in"],
            why="Every service that starts is open to the network at once. Your hosting company may have its own firewall, which OORTIA cannot see.",
            fix="Allow SSH first, then switch the firewall on. Doing it the other way round locks you out.",
            undo="sudo ufw disable, or sudo systemctl stop firewalld.",
            commands=["sudo ufw allow OpenSSH && sudo ufw enable", "sudo systemctl enable --now firewalld"],
        )  # fmt: skip


IMPORTANT = re.compile(
    r"^(openssl|libssl|openssh|linux-image|kernel|sudo|libc6|glibc|nginx|apache2|httpd|bind9?|curl|libcurl|systemd|xz|liblzma|"
    r"postgresql|mysql|mariadb|php)"
)


def waiting(ctx: Context) -> tuple[list[str], bool]:
    """(packages with updates waiting, whether these are known to be security fixes)"""
    if "apt-get" in ctx.tools:
        lines = ctx.part("apt")
        facts = dict(line.split(" ", 1) for line in lines if re.match(r"^(FILES|LISTS|NOW) \d+$", line))
        if facts.get("FILES", "0") == "0":
            raise Skip("The server has never fetched the list of updates.", "On the server, run: sudo apt update")
        if not any(re.match(r"^\d+ upgraded", line) for line in lines):
            raise Skip("The server's package tool reported an error.", "On the server, run: sudo apt-get check")
        days = (int(facts.get("NOW", 0)) - int(facts.get("LISTS", 0))) // 86400
        if days > 14:
            old = f"The server last fetched its list {days} days ago."
            ctx.note(NotChecked("security", "Newest security updates", old, "On the server, run: sudo apt update"))
        return [line.split()[1] for line in lines if line.startswith("Inst ") and re.search(r"security", line, re.I)], True
    if "dnf" in ctx.tools:
        ctx.need_root()
        lines = ctx.part("dnf")
        if "DONE" not in lines:
            raise Skip("The server has no saved list of updates.", "On the server, run: sudo dnf makecache")
        return [re.sub(r"-[^-]+-[^-]+$", "", line.split()[-1]) for line in lines if re.search(r"/Sec\.|security", line, re.I)], True
    if "apk" in ctx.tools:
        lines = ctx.part("apk")
        if "FILES 0" in lines:
            raise Skip("The server has no saved list of updates.", "On the server, run: apk update")
        if not any(line.startswith("Installed") for line in lines):
            raise Skip("The server's package tool reported an error.", "On the server, run: apk version")
        return [re.sub(r"-[^-]+-r\d+$", "", line.split()[0]) for line in lines if " < " in line], False
    raise Skip("OORTIA does not know this server's package tool.")


@SERVER.check("server.missing-updates", "security", "Security updates that are waiting")
def missing_updates(ctx: Context) -> Found:
    packages, security = waiting(ctx)
    if packages:
        names = sorted(set(packages), key=lambda n: (not IMPORTANT.match(n), n))
        yield ctx.finding(
            "server.missing-updates", "security", severity="high" if any(map(IMPORTANT.match, names)) else "medium",
            certainty="certain" if security else "likely", resource="packages",
            title=f"{len(names)} package{'s' if len(names) != 1 else ''} with {'security ' if security else ''}updates waiting",
            evidence=[f"Including: {', '.join(names[:8])}"] + ([] if security else ["This system does not say which ones are security fixes"]),
            why="The holes they close are public, so attackers already know how to use them.",
            fix="Install them at a quiet hour, after a backup. Services restart, and a new kernel needs a restart of the server.",
            undo="Install the old version of a package again if something breaks.",
            commands=[
                "sudo apt update && sudo apt upgrade" if "apt-get" in ctx.tools
                else "sudo dnf upgrade --security" if "dnf" in ctx.tools else "apk upgrade"
            ],
        )  # fmt: skip


@SERVER.check("server.no-auto-updates", "upkeep", "Automatic security updates")
def automatic_updates(ctx: Context) -> Found:
    if "apt-get" in ctx.tools:
        text = "\n".join(ctx.part("apt_auto"))
        on = bool(re.search(r'Unattended-Upgrade "[1-9]', text)) and "/unattended-upgrade" in text
        how = "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"
    elif "dnf" in ctx.tools:
        text = "\n".join(ctx.part("dnf_auto"))
        installs = re.search(r"^\s*apply_updates\s*=\s*(yes|true|1)", text, re.M | re.I)
        on = bool(re.search(r"^dnf-automatic-install enabled", text, re.M) or (installs and re.search(r"^dnf5?-automatic enabled", text, re.M)))
        how = "sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer"
    else:
        raise Skip("This Linux has no standard way to update itself.")
    if not on:
        yield ctx.finding(
            "server.no-auto-updates", "upkeep", severity="low", certainty="certain", title="The server does not install security updates by itself",
            resource="automatic updates", evidence=["Automatic installing of updates is off or not installed"],
            why="Someone has to remember it every week. Attacks often start within days of an update.",
            fix="Switch on automatic security updates.", undo="Switch the same setting off again.", commands=[how],
        )  # fmt: skip


@SERVER.check("server.restart-needed", "upkeep", "Updates that need a restart to work")
def restart_needed(ctx: Context) -> Found:
    lines = ctx.part("restart")
    if "dnf" in ctx.tools and not any("eboot" in line for line in lines):
        raise Skip("The server has no tool that says whether it needs a restart.", "On the server, run: sudo dnf install dnf-utils")
    if "dnf" not in ctx.tools and not {"REQUIRED", "KNOWS"} & set(lines):
        how = "On the server, run: sudo apt install unattended-upgrades" if "apt-get" in ctx.tools else ""
        raise Skip("The server keeps no note of whether it needs a restart.", how)
    if "REQUIRED" in lines or any("Reboot is required" in line for line in lines):
        packages = [line for line in lines if re.fullmatch(r"[\w.+-]+", line) and line not in ("REQUIRED", "KNOWS")]
        yield ctx.finding(
            "server.restart-needed", "upkeep", severity="medium", certainty="certain", title="Installed updates are not active until the server restarts",
            resource="restart", evidence=["The system asks for a restart" + (f" because of: {', '.join(packages[:5])}" if packages else "")],
            why="The server still runs the old version, with the hole the update should close.",
            fix="Restart the server at a quiet hour, and check that every service comes back.", undo="Nothing to undo.", commands=["sudo reboot"],
        )  # fmt: skip


@SERVER.check("server.old-system", "upkeep", "Linux versions that no longer get updates")
def old_system(ctx: Context) -> Found:
    id, version, name = ctx.about.get("ID", ""), ctx.about.get("VERSION_ID", ""), ctx.about.get("PRETTY_NAME", "This Linux")
    if id == "centos" and "stream" in ctx.about.get("NAME", "").lower():
        id = "centos-stream"
    if not version:
        return  # rolling systems, such as Arch, have no version that ends
    ends = next((ENDS[k] for k in (f"{id} {version}", f"{id} {'.'.join(version.split('.')[:2])}", f"{id} {version.split('.')[0]}") if k in ENDS), None)
    ends = ends or ctx.about.get("SUPPORT_END")
    if not ends:
        raise Skip(f"OORTIA does not know how long {name} gets updates.")
    days = (datetime.fromisoformat(ends).replace(tzinfo=UTC) - ctx.now).days
    if days < 120:
        yield ctx.finding(
            "server.old-system", "upkeep", severity="high" if days < 0 else "medium", certainty="certain",
            title=f"{name} {'no longer gets' if days < 0 else 'soon stops getting'} free security updates", resource="operating system",
            evidence=[f"Free updates {'ended' if days < 0 else 'end'} on {ends}"],
            why="New holes stay open for ever, and new software stops working on it.",
            fix="Set up a new server with a current version, move the services, then switch over. Some companies sell longer support.",
            undo="Keep the old server until the new one has run well for a week.",
        )  # fmt: skip


@SERVER.check("server.certificate-ending", "upkeep", "Certificates that are about to run out")
def certificates(ctx: Context) -> Found:
    lines = [*ctx.part("certificate"), *ctx.part("certificate_files")]
    if not lines:
        if listening(ctx).get(443, (False, ""))[0]:
            raise Skip("Port 443 is open, but the server showed no certificate, or it has no openssl program to read one.")
        return
    name, seen = "", set()
    for line in lines:
        if line.startswith("subject"):
            found = re.search(r"CN\s*=\s*([^,/]+)", line)
            name = found.group(1).strip() if found else "a website"
        elif line.startswith("notAfter=") and (name, line) not in seen:
            seen.add((name, line))
            ends = datetime.strptime(line[9:].replace(" GMT", ""), "%b %d %H:%M:%S %Y").replace(tzinfo=UTC)
            days = (ends - ctx.now).days
            left = "has run out" if days < 0 else "runs out today" if days == 0 else f"runs out in {days} day{'s' if days > 1 else ''}"
            if days <= 14:
                yield ctx.finding(
                    "server.certificate-ending", "upkeep", severity="critical" if days < 3 else "high", certainty="likely",
                    title=f"The certificate for {name} {left}", resource=f"certificate {name}",
                    evidence=[f"Valid until {ends:%Y-%m-%d}", "Certificates that renew themselves are normally replaced before this point"],
                    why="Browsers show a security warning and block visitors once it runs out.",
                    fix="Renew it, then find out why the automatic renewal did not run.", undo="Nothing to undo.",
                    commands=["sudo certbot renew --dry-run"],
                )  # fmt: skip


@SERVER.check("server.no-backup", "backups", "A backup job on the server")
def backups(ctx: Context) -> Found:
    ctx.need_root()
    if ctx.part("backup_tools") or ctx.part("own_timers"):
        saw = "OORTIA saw a backup job, but did not test a restore."
        ctx.note(NotChecked("backups", "Whether the backup really works", saw, "Restore one file or table to another place."))
        return
    kinds = {"postgres": "PostgreSQL", "pgsql": "PostgreSQL", "mysql": "MySQL", "mongodb": "MongoDB"}
    data = sorted({label for line in ctx.part("databases") for word, label in kinds.items() if word in line})
    if data:
        yield ctx.finding(
            "server.no-backup", "backups", severity="high", certainty="not sure", resource="backups",
            title=f"No backup job was found for the {' and '.join(data)} data on this server",
            evidence=[f"The server holds {' and '.join(data)} data", "No known backup program is in its scheduled tasks"],
            why="If the disk fails or someone deletes a table, the data may be gone for good.",
            fix="If your hosting company makes no backups, add a daily one that is stored on another machine.", undo="Remove the scheduled task.",
        )  # fmt: skip
    unseen = "They cannot be seen from inside the server."
    ctx.note(NotChecked("backups", "Backups made by your hosting company", unseen, "Look in the company's control panel."))


@SERVER.check("server.failed-service", "incidents", "Services that have stopped working")
def failed_services(ctx: Context) -> Found:
    if "systemctl" not in ctx.tools:
        raise Skip("This Linux does not use systemd, so it keeps no list of failed services.")
    lines = ctx.part("failed")
    if "DONE" not in lines:
        raise Skip("systemd did not answer.")
    for line in lines:
        if line == "DONE":
            continue
        unit = line.split()[0].lstrip("●* ") or line.split()[1]
        what = line.split(None, 4)[-1] if len(line.split()) > 4 else unit
        yield ctx.finding(
            "server.failed-service", "incidents", severity="medium", certainty="certain", title=f"The service {unit.removesuffix('.service')} has failed",
            resource=unit, evidence=[f"systemd reports it as failed: {what}"],
            why="It started and then stopped with an error. Whatever it does is not happening now.",
            fix="Read its last messages to find the first error, and fix that.", undo="Nothing to undo: this step only looks.",
            commands=[f"systemctl status {unit}", f"sudo journalctl -u {unit} -n 50"],
        )  # fmt: skip


@SERVER.check("server.container-unwell", "incidents", "Containers that keep crashing")
def containers(ctx: Context) -> Found:
    if "docker" not in ctx.tools:
        return
    lines = ctx.part("containers")
    if "DONE" not in lines:
        ctx.need_root()
        raise Skip("Docker did not answer.")
    for name, state, status in (line.split("|", 2) for line in lines if line.count("|") >= 2):
        if state in ("restarting", "dead") or "(unhealthy)" in status:
            yield ctx.finding(
                "server.container-unwell", "incidents", severity="high", certainty="certain", title=f"The container {name} is not working",
                resource=f"container {name}", evidence=[f"Docker says: {status}"], why="Whatever it does is not happening, or only sometimes.",
                fix="Read its last messages to find the first error, and fix that.", undo="Nothing to undo: this step only looks.",
                commands=[f"docker logs --tail 50 {name}"],
            )  # fmt: skip


@SERVER.check("server.disk-nearly-full", "performance", "Disks that are nearly full")
def full_disks(ctx: Context) -> Found:
    for part, what in (("disk", "space"), ("inodes", "room for new files")):
        if part == "disk" and not any("%" in line for line in ctx.part(part)):
            raise Skip("The server did not report its disks.")
        for line in ctx.part(part):
            found = re.match(r"^(\S+)\s+\d+\s+\d+\s+(\d+)\s+(\d+)%\s+(/.*)$", line)
            if not found or re.match(r"^(tmpfs|devtmpfs|squashfs|udev|shm|none|rootfs|efivarfs|overlay|[A-Z]:)", found.group(1)):
                continue
            used, place = int(found.group(3)), found.group(4)
            if not 85 <= used <= 100 or re.match(r"^/(snap|proc|sys|dev|run|boot/efi|mnt/wsl|usr/lib/wsl)(/|$)", place):
                continue
            free = f"{int(found.group(2)) / 1048576:.1f} GB free" if part == "disk" else f"{found.group(2)} files left"
            yield ctx.finding(
                "server.disk-nearly-full", "performance", severity="critical" if used >= 97 else "high" if used >= 92 else "medium", certainty="certain",
                title=f"The disk at {place} is {used}% full" + ("" if part == "disk" else " of files"), resource=f"{place} {what}",
                evidence=[f"{used}% used, {free}"], why="When it is full, databases stop, logins can fail and data can be damaged.",
                fix="Find what grew. Old logs, old backups and unused container images are the usual reasons.", undo="Deleted files cannot be brought back.",
                commands=[f"sudo du -xh --max-depth=2 {place} | sort -h | tail -20"],
            )  # fmt: skip


@SERVER.check("server.overloaded", "performance", "Too little memory or processor time")
def overloaded(ctx: Context) -> Found:
    numbers = {m.group(1): int(m.group(2)) for line in ctx.part("memory") if (m := re.match(r"^(\w+):\s+(\d+)", line))}
    total, free = numbers.get("MemTotal", 0), numbers.get("MemAvailable")
    up = [line.split() for line in ctx.part("uptime")]
    if not total or free is None or len(up) < 3:
        raise Skip("The server did not report its memory and load.")
    if free / total < 0.06:
        yield ctx.finding(
            "server.overloaded", "performance", severity="medium", certainty="likely", title=f"Only {free / total:.0%} of the server's memory is free",
            resource="memory", evidence=[f"{free // 1024} MB of {total // 1024} MB is free", f"Swap free: {numbers.get('SwapFree', 0) // 1024} MB"],
            why="When memory runs out, Linux stops programs without warning, often the database.",
            fix="Find the program that uses the most. Lower its limit, or move to a larger server.", undo="Put the old limit back.",
            commands=["ps aux --sort=-%mem | head"],
        )  # fmt: skip
    load, processors = float(up[1][2]), int(up[2][0])
    if processors and load > 2 * processors:
        yield ctx.finding(
            "server.overloaded", "performance", severity="medium", certainty="likely", title="The server has far more work than it can do",
            resource="processor", evidence=[f"On average {load:.1f} tasks waited over 15 minutes, for {processors} processor(s)"],
            why="Pages and jobs become slow for everyone.", fix="Find the program that uses the most, and see whether it is stuck.",
            undo="Nothing to undo: this step only looks.", commands=["top -b -n1 | head -20"],
        )  # fmt: skip


@SERVER.check("server.memory-killed", "performance", "Programs stopped because memory ran out")
def memory_killed(ctx: Context) -> Found:
    ctx.need_root()
    if "journalctl" not in ctx.tools:
        raise Skip("This Linux keeps no system journal.")
    if "DONE" not in ctx.part("memory_killed"):
        raise Skip("The system journal could not be read, or it is too large to read in time.")
    count = int(ctx.part("memory_killed")[0])
    if count:
        yield ctx.finding(
            "server.memory-killed", "performance", severity="medium", certainty="certain", title="Linux stopped programs because memory ran out",
            resource="memory kills", evidence=[f"The system log has {count} message(s) about it from the last 7 days"],
            why="The program that was stopped is often the most important one.", fix="Find which program was stopped and why it grew.",
            undo="Nothing to undo: this step only looks.", commands=["sudo journalctl -k --since=-7days | grep -i 'out of memory'"],
        )  # fmt: skip


def outside_probe(address: Address) -> Callable[[int], bool | None]:
    """Can this computer connect to a port? None means that the answer would say nothing about the internet."""
    try:
        places = {info[4][0] for info in socket.getaddrinfo(address.host, None, type=socket.SOCK_STREAM)} if address.direct else set()
    except OSError:
        places = set()
    public = [p for p in places if ipaddress.ip_address(p.split("%")[0]).is_global]

    def probe(port: int) -> bool | None:
        if not public:
            return None
        for place in public[:2]:
            try:
                socket.create_connection((place, port), timeout=4).close()
                return True
            except OSError:
                continue
        return False

    return probe


def scan(parts: dict[str, list[str]], address: Address, name: str, areas: Sequence[str] | None = None, now: datetime | None = None,
         probe: Callable[[int], bool | None] | None = None, asked_sudo: bool = False) -> Outcome:  # fmt: skip
    context = Context(parts, address, name, now or datetime.now(UTC), probe or outside_probe(address), asked_sudo)
    outcome = run_checks([(c, context) for c in SERVER.checks if not areas or c.area in areas], explain, workers=8)
    for area, what, reason in (
        ("cost", "What this server costs", "Only your account at the hosting company shows the price."),
        ("deployments", "Your code repository", "This check covered the server only."),
        ("reliability", "Whether a second server takes over", "It cannot be seen from inside one server."),
    ):
        if not areas or area in areas:
            outcome.not_checked.append(NotChecked(area, what, reason, "Run: oortia connect github <owner>/<repo>" if area == "deployments" else ""))
    return outcome
