"""Checks that work for every cloud. They only see the facts in facts.py."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from datetime import UTC, datetime
from typing import Any

from ..models import Finding, NotChecked
from ..scan import Gaps, Outcome, Registry, Skip, run_checks
from ..server.checks import CONTROL, DATABASES
from ..server.lifetimes import ENDS
from .door import NotAllowed, Refused
from .facts import WATCHED, Cloud, Open

CLOUD = Registry()
#: check id -> the kind of thing it looks at. A cloud without that kind skips the check.
NEEDS: dict[str, str] = {}
Found = Iterator[Finding]
NAMES = {
    "almalinux": "AlmaLinux",
    "centos": "CentOS",
    "centos-stream": "CentOS Stream",
    "rhel": "Red Hat",
    "ol": "Oracle Linux",
    "opensuse-leap": "openSUSE Leap",
}


def check(id: str, area: str, looks_for: str, needs: str):
    NEEDS[id] = needs
    return CLOUD.check(id, area, looks_for, everywhere=False)


class Context(Gaps):
    def __init__(self, cloud: Cloud, account: str, now: datetime) -> None:
        super().__init__()
        self.cloud, self.account, self.now = cloud, account, now

    def finding(self, check: str, area: str, **fields: Any) -> Finding:
        return Finding(check=check, area=area, account=self.account, **fields)

    def known(self, things: Iterable[Any], field: str, area: str, what: str) -> list[Any]:
        """Only the things whose answer the company gives. The others are reported as not checked."""
        things = list(things)
        silent = [t for t in things if getattr(t, field) in (None, "")]
        if silent:
            names = ", ".join(t.name for t in silent[:4]) + (f" and {len(silent) - 4} more" if len(silent) > 4 else "")
            self.note(NotChecked(area, f"{what}: {names}", f"{self.cloud.label} did not say, or OORTIA cannot read it yet."))
        return [t for t in things if getattr(t, field) not in (None, "")]


def explain(error: Exception) -> Skip:
    if isinstance(error, Skip):
        return error
    if isinstance(error, Refused):
        said = f" It said: {error.message[:160]}" if error.message else ""
        if error.status == 401 or re.search(r"key is invalid|credential (is not valid|does not exist)|invalid signature", error.message, re.I):  # OVH says 403
            return Skip("The login was refused. It may have ended or been removed.", "Sign in again or make a new key, then repeat.")
        if error.status in (402, 403):
            return Skip(f"This login may not read that.{said}", "Give it the right to read this, then repeat.")
        if error.status == 404:
            return Skip("The company says this does not exist.")
        if error.status == 429:
            return Skip("The company asked OORTIA to slow down.", "Wait a few minutes, then repeat.")
        return Skip(f"The company answered with error {error.status}.{said}", "Try again later.")
    if isinstance(error, NotAllowed):
        return Skip("OORTIA stopped itself, because this read is not on its list. Please report this.")
    if isinstance(error, (KeyError, TypeError, AttributeError, ValueError)):
        detail = f": {str(error)[:60]}" if isinstance(error, KeyError) else ""
        said = f"The company's answer had a form that OORTIA does not know ({type(error).__name__}{detail})."
        return Skip(said, "Update OORTIA. If this stays, please report it.")
    return Skip(f"OORTIA hit an internal error ({type(error).__name__}). Please report this.")


def _named(open: Open) -> dict[int, str]:
    return {p: n for p, n in WATCHED.items() if open.first <= p <= open.last}


@check("cloud.open-port", "security", "Database and login ports open to the internet", "servers")
def open_ports(ctx: Context) -> Found:
    for server in ctx.known(ctx.cloud.all("servers"), "firewall", "security", "Firewall rules of servers"):
        if not server.public:
            continue
        everything = [o for o in server.open if o.last - o.first > 60000]
        named = {p: n for o in server.open if o not in everything for p, n in _named(o).items()}
        ssh = any(o.first <= 22 <= o.last for o in server.open)
        if everything:
            what, severity = "Every port", "critical" if set(named) & (set(DATABASES) | set(CONTROL)) else "high"
        elif named:
            what = ", ".join(f"{n} ({p})" for p, n in sorted(named.items())[:4])
            severity = "critical" if set(named) & (set(DATABASES) | set(CONTROL)) else "high"
        elif ssh:
            what, severity = "SSH (22)", "low"
        else:
            continue
        if server.running is False:
            severity = "medium" if severity != "low" else "low"
        rules = [o for o in server.open if o not in everything and _named(o)] + everything or server.open
        yield ctx.finding(
            "cloud.open-port",
            "security",
            severity=severity,
            certainty="likely",
            region=server.where or "global",
            title=f"{what} open to the whole internet on {server.name}",
            resource=server.id,
            evidence=[f"{rule} lets every address in" for rule in list(dict.fromkeys(o.rule for o in rules))[:3]]
            + [f"The server's address is {server.public[0]}"]
            + (["The server is switched off now"] if server.running is False else []),
            why="Robots try SSH on every address, all day. It is safe only if nobody can sign in with a password."
            if what.startswith("SSH")
            else "Attackers try these ports on every address, all day. Any program that starts there is exposed at once.",
            fix="Allow only the addresses that need it.",
            undo="Add the old rule again. Write it down before you remove it.",
        )


@check("cloud.no-firewall", "security", "Servers without the company's firewall in front", "servers")
def no_firewall(ctx: Context) -> Found:
    for server in ctx.cloud.all("servers"):
        if server.firewall is False and server.public:
            yield ctx.finding(
                "cloud.no-firewall",
                "security",
                severity="medium",
                certainty="certain",
                region=server.where or "global",
                title=f"No {ctx.cloud.label} firewall protects {server.name}",
                resource=server.id,
                evidence=[f"The server has the internet address {server.bare or server.public[0]}", f"No firewall at {ctx.cloud.label} is connected to it"],
                why="Every service that starts on it is open to the internet at once. It may have a firewall inside, which this check cannot see.",
                fix="Make a firewall that lets in only what you need, such as 80 and 443, and SSH from your own address. Then connect it to the server.",
                undo="Disconnect the firewall from the server.",
                commands=["oortia connect server <user>@<address>"],
            )


@check("cloud.open-database", "security", "Databases that any address may connect to", "databases")
def open_databases(ctx: Context) -> Found:
    for db in ctx.known(ctx.cloud.all("databases"), "everyone", "security", "Who may connect to databases"):
        if db.everyone:
            yield ctx.finding(
                "cloud.open-database",
                "security",
                severity="critical",
                certainty="certain",
                region=db.where or "global",
                title=f"Database {db.name} accepts connections from the whole internet",
                resource=db.id,
                evidence=[db.proof or "Its list of allowed addresses lets everyone in"],
                why="Only the password stands between the internet and your data.",
                fix="Allow only the servers and people that need it.",
                undo="Add the old address range again.",
            )


@check("cloud.plain-database", "security", "Databases that accept connections without encryption", "databases")
def plain_databases(ctx: Context) -> Found:
    for db in ctx.known(ctx.cloud.all("databases"), "plain", "security", "Whether databases demand encrypted connections"):
        if db.plain:
            yield ctx.finding(
                "cloud.plain-database",
                "security",
                severity="medium" if db.everyone else "low",
                certainty="certain",
                region=db.where or "global",
                title=f"Database {db.name} accepts connections without encryption",
                resource=db.id,
                evidence=["Its settings do not require an encrypted connection"],
                why="Passwords and data can be read on the way.",
                fix="First make sure every program connects with encryption. Then require it.",
                undo="Allow connections without encryption again.",
            )


@check("cloud.public-files", "security", "File storage open to the internet", "buckets")
def public_buckets(ctx: Context) -> Found:
    for bucket in ctx.known(ctx.cloud.all("buckets"), "everyone", "security", "Who may read file storage"):
        if bucket.everyone:
            yield ctx.finding(
                "cloud.public-files",
                "security",
                severity="high",
                certainty="certain",
                region=bucket.where or "global",
                title=f"Anyone on the internet can {bucket.verb} files in {bucket.name}",
                resource=bucket.id,
                evidence=[bucket.proof or "It is set to public"],
                why="Strangers can fill it at your cost, or put harmful files in it."
                if bucket.verb == "put"
                else "This is right for a website's pictures, and a data leak for anything else.",
                fix="If it is not meant to be public, make it private. Move the public files to a storage of their own.",
                undo="Make it public again.",
            )


@check("cloud.domain-unlocked", "security", "Domains that could be moved away", "rented")
def unlocked_domains(ctx: Context) -> Found:
    for item in ctx.cloud.all("rented"):
        if item.what == "domain" and item.locked is False:
            yield ctx.finding(
                "cloud.domain-unlocked",
                "security",
                severity="medium",
                certainty="certain",
                title=f"The domain {item.name} is not locked",
                resource=item.id,
                evidence=["Its transfer lock is off"],
                why="Someone who gets into your account or mail could move the domain to another company.",
                fix="Switch the transfer lock on.",
                undo="Switch it off again before you move the domain yourself.",
            )


@check("cloud.no-backup", "backups", "Servers without backups at the company", "servers")
def servers_without_backup(ctx: Context) -> Found:
    for server in ctx.known([s for s in ctx.cloud.all("servers") if not s.node], "backups", "backups", "Backups of servers"):
        if not server.backups:
            yield ctx.finding(
                "cloud.no-backup",
                "backups",
                severity="high",
                certainty="likely",
                region=server.where or "global",
                title=f"{server.name} has no backup at {ctx.cloud.label}",
                resource=server.id,
                evidence=[server.backup_proof or "No automatic backup is switched on"],
                why="If the disk fails or someone deletes it, everything on it is gone. You may have a backup elsewhere, which this check cannot see.",
                fix="Switch on automatic backups for this server, then try once to bring one back.",
                undo="Switch the backups off again.",
            )


@check("cloud.database-no-backup", "backups", "Databases without backups", "databases")
def databases_without_backup(ctx: Context) -> Found:
    for db in ctx.known(ctx.cloud.all("databases"), "backups", "backups", "Backups of databases"):
        if not db.backups:
            yield ctx.finding(
                "cloud.database-no-backup",
                "backups",
                severity="critical",
                certainty="certain",
                region=db.where or "global",
                title=f"Database {db.name} has no automatic backups",
                resource=db.id,
                evidence=["Automatic backups are switched off"],
                why="One wrong command can destroy the data, with no way back.",
                fix="Switch on daily backups.",
                undo="Switch them off again.",
            )


@check("cloud.easy-to-delete", "backups", "Servers and databases that one wrong command can delete", "servers")
def easy_to_delete(ctx: Context) -> Found:
    servers = [s for s in ctx.cloud.all("servers") if not s.node]
    things = [("server", s) for s in ctx.known(servers, "protected", "backups", "Delete protection of servers")]
    if "databases" in ctx.cloud.covers:
        things += [("database", d) for d in ctx.known(ctx.cloud.all("databases"), "protected", "backups", "Delete protection of databases")]
    for what, thing in things:
        if thing.protected is False:
            yield ctx.finding(
                "cloud.easy-to-delete",
                "backups",
                severity="medium" if what == "database" else "low",
                certainty="certain",
                region=thing.where or "global",
                title=f"One wrong command can delete the {what} {thing.name}",
                resource=thing.id,
                evidence=["Delete protection is off"],
                why="A script, a tired person or an AI agent can delete it by mistake.",
                fix="Switch on delete protection. It costs nothing.",
                undo="Switch it off before you delete it on purpose.",
            )


@check("cloud.files-gone", "backups", "File storage where deleted files are gone", "buckets")
def files_gone(ctx: Context) -> Found:
    for bucket in ctx.known(ctx.cloud.all("buckets"), "keeps_deleted", "backups", "Whether deleted files can come back"):
        if not bucket.keeps_deleted:
            yield ctx.finding(
                "cloud.files-gone",
                "backups",
                severity="medium",
                certainty="certain",
                region=bucket.where or "global",
                title=f"Deleted files in {bucket.name} cannot come back",
                resource=bucket.id,
                evidence=["Old versions and deleted files are not kept"],
                why="A mistake or an attack that deletes or changes files is final.",
                fix="Keep old versions, or keep deleted files for some days.",
                undo="Switch it off again. Kept files cost storage until then.",
            )


@check("cloud.one-copy", "reliability", "Databases that run on one machine", "databases")
def one_copy(ctx: Context) -> Found:
    for db in ctx.known(ctx.cloud.all("databases"), "copies", "reliability", "How many machines run databases"):
        if db.copies < 2:
            yield ctx.finding(
                "cloud.one-copy",
                "reliability",
                severity="low",
                certainty="certain",
                region=db.where or "global",
                title=f"Database {db.name} runs on one machine",
                resource=db.id,
                evidence=["It has no second machine that takes over"],
                why="When that machine fails, everything that uses the database stops until it is repaired.",
                fix="Add a second machine if an hour without it would hurt. It roughly doubles the price.",
                undo="Remove the second machine.",
            )


@check("cloud.unused-disk", "cost", "Disks that nothing uses", "disks")
def unused_disks(ctx: Context) -> Found:
    for disk in ctx.cloud.all("disks"):
        if not disk.used:
            since = f", and has been free since {disk.since:%Y-%m-%d}" if disk.since else ""
            yield ctx.finding(
                "cloud.unused-disk",
                "cost",
                severity="low",
                certainty="certain",
                region=disk.where or "global",
                monthly_cost=disk.dollars,
                title=f"The disk {disk.name} ({disk.gb} GB) is used by nothing",
                resource=disk.id,
                evidence=[f"No server is connected to it{since}"],
                why="You pay for it every month.",
                fix="Look at what is on it. Keep a copy, then delete the disk.",
                undo="A deleted disk cannot come back, so make the copy first.",
            )


@check("cloud.unused-address", "cost", "Internet addresses that nothing uses", "addresses")
def unused_addresses(ctx: Context) -> Found:
    for address in ctx.cloud.all("addresses"):
        if not address.used:
            yield ctx.finding(
                "cloud.unused-address",
                "cost",
                severity="low",
                certainty="certain",
                region=address.where or "global",
                title=f"The internet address {address.ip} is used by nothing",
                resource=address.id,
                monthly_cost=address.dollars,
                evidence=["It is reserved, but connected to nothing"],
                why="Most companies charge for reserved addresses.",
                fix="Give it back, unless a domain or a partner still points to it.",
                undo="You will probably not get the same address again.",
            )


@check("cloud.paid-while-off", "cost", "Servers that are off and still cost money", "servers")
def paid_while_off(ctx: Context) -> Found:
    for server in ctx.known([s for s in ctx.cloud.all("servers") if not s.trouble], "running", "cost", "Whether servers are switched on"):
        if not server.running and server.paid_when_off:
            yield ctx.finding(
                "cloud.paid-while-off",
                "cost",
                severity="low",
                certainty="certain",
                region=server.where or "global",
                monthly_cost=server.dollars,
                title=f"{server.name} is switched off, but you still pay for it",
                resource=server.id,
                evidence=["It is switched off", f"{ctx.cloud.label} still charges for it" + (f": {server.price} a month" if server.price else "")],
                why="Switching a server off does not stop the bill here.",
                fix="If you no longer need it, make a copy, then delete the server or stop its renewal.",
                undo="Make a new server from the copy. It gets another address.",
            )


@check("cloud.old-system", "upkeep", "Servers made from a Linux version that no longer gets updates", "servers")
def old_systems(ctx: Context) -> Found:
    for server in ctx.known(ctx.cloud.all("servers"), "system", "upkeep", "Which system runs on servers"):
        id, _, version = server.system.partition(" ")
        ends = next((ENDS[k] for k in (f"{id} {version}", f"{id} {version.split('.')[0]}") if k in ENDS), None)
        if not ends and id != "ubuntu-pro":
            what = f"How long {NAMES.get(id, id.capitalize())} {version} on {server.name} still gets fixes"
            ctx.note(NotChecked("upkeep", what, "This version is not in OORTIA's list."))
        if ends and (days := (datetime.fromisoformat(ends).replace(tzinfo=UTC) - ctx.now).days) < 120:
            name = f"{NAMES.get(id, id.capitalize())} {version}"
            yield ctx.finding(
                "cloud.old-system",
                "upkeep",
                severity="high" if days < 0 else "medium",
                certainty="likely",
                region=server.where or "global",
                title=f"{server.name} was made with {name}, which {'no longer gets' if days < 0 else 'soon stops getting'} free security updates",
                resource=server.id,
                evidence=[f"Free updates for {name} {'ended' if days < 0 else 'end'} on {ends}", "It may have been upgraded from inside since then"],
                why="New holes stay open for ever.",
                fix="Look at the version on the server. If it is still this one, move to a new server with a current version.",
                undo="Keep the old server until the new one has run well for a week.",
                commands=["cat /etc/os-release"],
            )


@check("cloud.old-database", "upkeep", "Database versions that no longer get fixes", "databases")
def old_databases(ctx: Context) -> Found:
    for db in ctx.known(ctx.cloud.all("databases"), "ends", "upkeep", "How long databases still get fixes"):
        if (days := (db.ends - ctx.now).days) < 120:
            yield ctx.finding(
                "cloud.old-database",
                "upkeep",
                severity="high" if days < 0 else "medium",
                certainty="certain",
                region=db.where or "global",
                title=f"Database {db.name} runs {db.engine}, which {'no longer gets' if days < 0 else 'soon stops getting'} fixes",
                resource=db.id,
                evidence=[f"{db.ends_says or ctx.cloud.label} gave {db.ends:%Y-%m-%d} as the last day"],
                why="New holes stay open, or the company upgrades it on a day you did not choose, or charges extra.",
                fix="Make a copy, upgrade the copy, test your program with it, then upgrade the real one.",
                undo="Go back to the copy you made before.",
            )


@check("cloud.certificate-ending", "upkeep", "Certificates that are about to run out", "certificates")
def certificates(ctx: Context) -> Found:
    everything = ctx.cloud.all("certificates")
    ctx.known([c for c in everything if not c.trouble], "ends", "upkeep", "When certificates run out")
    for cert in everything:
        days = (cert.ends - ctx.now).days if cert.ends else None
        soon = days is not None and days < (14 if cert.renews else 30)
        if soon or cert.trouble:
            name = f"The certificate {cert.name}"
            state = "could not be renewed" if not soon else "has run out" if days < 0 else f"runs out in {days} day{'' if days == 1 else 's'}"
            if not cert.ends:
                name, state = cert.name, "has no working certificate"
            yield ctx.finding(
                "cloud.certificate-ending",
                "upkeep",
                severity="critical" if soon and days < 3 else "high",
                certainty="certain",
                title=f"{name} {state}",
                resource=cert.id,
                evidence=[
                    t
                    for t in (f"Valid until {cert.ends:%Y-%m-%d}" if cert.ends else "", cert.trouble, "" if cert.renews else "It does not renew by itself")
                    if t
                ],
                why="Browsers show a security warning and block visitors once it runs out.",
                fix="Renew or replace it, and use one that renews itself.",
                undo="Nothing to undo.",
            )


@check("cloud.ending", "upkeep", "Domains and services that stop unless someone pays", "rented")
def ending(ctx: Context) -> Found:
    everything = ctx.cloud.all("rented")
    ctx.known([i for i in everything if not i.trouble], "ends", "upkeep", "Until when it is paid")
    for item in everything:
        if item.trouble or not item.ends or item.renews:
            continue
        days = (item.ends - ctx.now).days
        if days < 60:
            yield ctx.finding(
                "cloud.ending",
                "upkeep",
                severity="critical" if days < 7 else "high" if days < 30 else "medium",
                certainty="certain" if item.renews is False else "likely",
                title=f"The {item.what} {item.name} {'has ended' if days < 0 else f'ends in {days} days'}"
                + (" and will not renew" if item.renews is False else ""),
                resource=item.id,
                evidence=[f"Paid until {item.ends:%Y-%m-%d}", "Automatic renewal is off" if item.renews is False else "Automatic renewal could not be read"],
                why="The website and mail stop, and someone else can buy the name." if item.what == "domain" else "It stops, and its data can be deleted.",
                fix="Pay for it or switch on automatic renewal, unless you want it to end.",
                undo="Switch automatic renewal off again.",
            )


@check("cloud.trouble", "incidents", "Things the company itself reports as broken", "servers")
def trouble(ctx: Context) -> Found:
    for name, what in ctx.cloud.troubles():
        yield ctx.finding(
            "cloud.trouble",
            "incidents",
            severity="high",
            certainty="certain",
            title=f"{ctx.cloud.label} reports a problem with {name}",
            resource=name,
            evidence=[what],
            why="Everything in it can stop, and later be deleted.",
            fix="Sign in to the company's control panel, read the message there, and pay or answer what it asks for.",
            undo="Nothing to undo: this step only looks.",
        )
    for kind in ("servers", "databases", "rented"):
        for thing in ctx.cloud.all(kind) if kind in ctx.cloud.covers else ():
            if thing.trouble:
                yield ctx.finding(
                    "cloud.trouble",
                    "incidents",
                    severity="high",
                    certainty="certain",
                    region=getattr(thing, "where", "") or "global",
                    title=f"{ctx.cloud.label} reports a problem with {thing.name}",
                    resource=thing.id,
                    evidence=[thing.trouble],
                    why="It may already have stopped working.",
                    fix="Open it in the company's control panel and read the message there.",
                    undo="Nothing to undo: this step only looks.",
                )


def scan(cloud: Cloud, account: str, areas: Sequence[str] | None = None) -> Outcome:
    context = Context(cloud, account, cloud.now)
    jobs = [(c, context) for c in CLOUD.checks if NEEDS[c.id] in cloud.covers]
    jobs += [(c, context) for c in (cloud.more.checks if cloud.more else ())]
    outcome = run_checks([job for job in jobs if not areas or job[0].area in areas], explain, workers=8)
    outcome.not_checked += [gap for gap in cloud.gaps() if not areas or gap.area in areas]
    if not areas or "deployments" in areas:
        outcome.not_checked.append(
            NotChecked("deployments", "Your code repository", f"This check covered {cloud.label} only.", "Run: oortia connect github <owner>/<repo>")
        )
    return outcome
