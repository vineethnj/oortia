"""Hostinger: rented servers, websites, domains. Formats: https://github.com/hostinger/api

Several Hostinger addresses answer a plain GET with a password, a key or a domain's transfer code.
None of those is on the list below, and the door refuses everything that is not on it.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any

from ..models import Finding, NotChecked
from ..scan import Registry, Skip
from . import logins
from .checks import Context
from .door import Door, Refused
from .facts import Certificate, Cloud, Open, Rented, Rule, Server, let_in, odd_and_watched, ports, reaches_all, summarise, system_from, when

_DOMAIN = r"[a-z0-9-]+(\.[a-z0-9-]+)+"
NAMED = {"ssh": 22, "http": 80, "https": 443, "mysql": 3306, "postgresql": 5432}


class Hostinger(Cloud):
    kind, label = "hostinger", "Hostinger"
    covers = ("servers", "certificates", "rented")
    login = (
        "Hostinger has no read-only keys: every key can do what you can do. Make one just for OORTIA in hPanel under Account, API, with an end date, "
        "and delete it when you are done. OORTIA itself can only open a short list of reading addresses."
    )
    blind = (
        ("performance", "How busy servers and websites are", "OORTIA does not read Hostinger's measurements yet. A server check can: oortia connect server"),
        ("incidents", "Whether your websites answer", "OORTIA does not open your websites."),
        ("security", "Mail, online shops and AI products", "OORTIA does not read these at Hostinger yet."),
    )

    def __init__(self, token: str, opener: Any = None, now: datetime | None = None) -> None:
        super().__init__(now)
        self._token = token
        site = r"/api/hosting/v1/accounts/[a-z0-9_]+"
        reads = (
            r"/api/vps/v1/(virtual-machines|firewall)",
            r"/api/vps/v1/virtual-machines/\d+/(backups|monarx)",
            r"/api/domains/v1/portfolio",
            rf"/api/domains/v1/portfolio/{_DOMAIN}",
            r"/api/billing/v1/subscriptions",
            r"/api/hosting/v1/websites",
            rf"{site}/websites/{_DOMAIN}/ssl/status",
            rf"{site}/(malware/overview|databases/remote-connections|backups/snapshots)",
        )
        # Hostinger allows 90 a minute, and blocks an address that goes over it again and again.
        self.door = Door("https://developers.hostinger.com", reads, lambda url: {"Authorization": f"Bearer {token}"}, opener=opener, per_minute=75)

    @classmethod
    def open(cls, name: str = "") -> Hostinger:
        if token := logins.hostinger():
            return cls(token)
        raise Skip("No Hostinger login was found on this computer.", "Set HOSTINGER_API_TOKEN, or run: hostinger config set api_token")

    def who(self) -> str:
        self.machines()  # proves that the key works
        return f"account of key {logins.fingerprint(self._token)}"  # Hostinger does not say whose key it is

    def warning(self) -> str:
        return "Hostinger has no read-only keys. This key can change and buy things, so give it an end date and keep it safe. OORTIA only uses it to read."

    def pages(self, path: str, **query: Any) -> list[dict[str, Any]]:
        found, page = [], 1
        while True:
            answer = self.door.get(path, page=page, **query)
            found += answer["data"]
            if not answer["data"] or len(found) >= answer["meta"]["total"]:
                return found
            page += 1

    def machines(self) -> list[dict[str, Any]]:
        return self._memo.get("machines", lambda: [m for m in self.door.get("/api/vps/v1/virtual-machines") if m["state"] not in ("destroyed", "destroying")])

    def walls(self) -> dict[int, dict[str, Any]]:
        return self._memo.get("walls", lambda: {w["id"]: w for w in self.pages("/api/vps/v1/firewall")})

    def bills(self) -> list[dict[str, Any]]:
        return self._memo.get("bills", lambda: self.door.get("/api/billing/v1/subscriptions"))

    def sites(self) -> list[dict[str, Any]]:
        def fetch() -> list[dict[str, Any]]:
            sites = self.pages("/api/hosting/v1/websites", per_page=100)
            return [s for s in sites if s["domain"] and s["username"] and s["is_enabled"]]

        return self._memo.get("sites", fetch)

    def accounts(self) -> list[str]:
        return sorted({s["username"] for s in self.sites()})

    def newest(self, dates: list[Any]) -> tuple[bool, str]:
        """(is there a backup of the last two weeks, how to say it)"""
        last = max((d for d in map(when, dates) if d), default=None)
        return bool(last and self.now - last < timedelta(days=14)), f"The newest backup is from {last:%Y-%m-%d}" if last else "Hostinger holds no backup of it"

    def servers(self) -> list[Server]:
        machines = self.machines()
        walls = self.walls() if machines else {}
        bills = {b["id"]: b for b in self.bills()} if machines else {}

        def look(m: dict[str, Any]) -> Server:
            public = [a["address"] for a in [*(m["ipv4"] or []), *(m.get("ipv6") or [])]]
            wall = walls.get(m["firewall_group_id"] or 0)
            rules = []
            for order, rule in enumerate(wall["rules"] if wall else []):
                protocol = str(rule["protocol"]).lower()
                if protocol in ("tcp", "any", *NAMED) and reaches_all([rule.get("source_detail") or rule.get("source")], public):
                    port = NAMED.get(protocol)
                    opened = Open(port, port, "") if port else ports("" if protocol == "any" else rule.get("port"), "")
                    if opened:
                        rules.append(Rule(order, rule["action"] == "accept", [opened], f"The firewall {wall['name']}"))
            safe, said = self.newest([b["created_at"] for b in self.pages(f"/api/vps/v1/virtual-machines/{m['id']}/backups")])
            bill = bills.get(m.get("subscription_id")) or {}
            months = {"month": 1, "year": 12}.get(bill.get("billing_period_unit", ""), 0) * (bill.get("billing_period") or 0)
            price = round(bill["renewal_price"] / 100 / months, 2) if months else None
            return Server(
                id=str(m["id"]),
                name=m["hostname"] or f"server {m['id']}",
                running=None if m["state"] == "error" else m["state"] not in ("stopped", "stopping", "suspended", "suspending"),
                public=public,
                firewall=True if wall else None if m["firewall_group_id"] else False,
                open=summarise(let_in(rules, odd_and_watched())),
                backups=safe,
                backup_proof=said,
                system=system_from((m.get("template") or {}).get("name")),
                paid_when_off=True,
                dollars=price if bill.get("currency_code") == "USD" else None,
                price=f"{price:.2f} {bill['currency_code']}" if price else "",
                trouble=f"Its state is {m['state']}" if m["state"] in ("error", "suspended", "suspending") else "",
            )

        return self.each(machines, look)

    def certificates(self) -> list[Certificate]:
        def look(site: dict[str, Any]) -> Certificate:
            state = self.door.get(f"/api/hosting/v1/accounts/{site['username']}/websites/{site['domain']}/ssl/status")
            words = {
                "not_installed": "The website has no certificate",
                "waiting_for_retry": "Hostinger could not install it, and will try again",
                "failed": "Hostinger could not install it",
                "expired": "Hostinger says it has run out",
            }
            said = words.get(state["status"], "")
            if state.get("last_error") and state["status"] in ("failed", "waiting_for_retry"):
                said += f": {state['last_error']}"
            return Certificate(
                id=site["domain"], name=site["domain"], ends=when(state.get("expires_at")), renews=state.get("provider") != "custom", trouble=said
            )

        return self.each(self.sites(), look)

    def rented(self) -> list[Rented]:
        def look(d: dict[str, Any]) -> Rented:
            more = self.door.get(f"/api/domains/v1/portfolio/{d['domain'].lower()}") if d["status"] == "active" else {}
            asks = [n for n, c in (more.get("contact_verification") or {}).items() if (c or {}).get("status") in ("pending", "suspended")]
            trouble = f"Its state is {d['status']}" if d["status"] in ("expired", "suspended", "failed") else ""
            if d["status"] == "pending_verification":
                trouble = "It waits until you confirm who you are. Look for a mail from Hostinger"
            if asks:
                trouble = trouble or f"You must confirm the owner's {asks[0].replace('_', ' ')}, or the domain will be stopped"
            return Rented(
                id=d["domain"],
                name=d["domain"],
                what="domain",
                ends=when(d.get("expires_at")),
                trouble=trouble,
                locked=more["is_locked"] if more and more["is_lockable"] else None,
            )

        found = self.each([d for d in self.door.get("/api/domains/v1/portfolio") if d.get("domain") and d["status"] != "deleted"], look)
        for bill in self.bills():
            if bill["status"] in ("active", "not_renewing", "paused", "in_trial"):
                ends = when(bill.get("expires_at") or bill.get("next_billing_at"))
                found.append(
                    Rented(
                        id=bill["id"], name=bill["name"], what="service", ends=ends, renews=bool(bill["is_auto_renewed"]) and bill["status"] != "not_renewing"
                    )
                )
        return found


HOSTINGER = Registry()
Found = Iterator[Finding]


@HOSTINGER.check("hostinger.malware", "security", "Harmful files that Hostinger's scanner found", everywhere=False)
def malware(ctx: Context) -> Found:
    cloud = ctx.cloud
    places = [(m["hostname"] or f"server {m['id']}", f"/api/vps/v1/virtual-machines/{m['id']}/monarx", "malicious", "compromised") for m in cloud.machines()]
    places += [(a, f"/api/hosting/v1/accounts/{a}/malware/overview", "malicious_non_remediated", "compromised_non_remediated") for a in cloud.accounts()]
    without = []
    for name, path, bad, hurt in places:
        try:
            seen = cloud.door.get(path)
        except Refused as error:
            if error.status in (404, 422):
                without.append(name)
                continue
            raise
        harmful, changed = seen[bad] or 0, seen[hurt] or 0
        if harmful or changed:
            yield ctx.finding(
                "hostinger.malware",
                "security",
                severity="critical",
                certainty="certain",
                title=f"Harmful files were found on {name}",
                resource=name,
                evidence=[f"Hostinger's scanner counts {harmful} harmful files and {changed} files that were changed by an attacker"],
                why="Someone has probably been inside. They can read your data and use your website to attack visitors.",
                fix="Open the malware page in hPanel. Change all passwords, bring back a clean backup from before that day, and update everything.",
                undo="Keep a copy of the current files, in case you need to look at them later.",
            )
    if without:
        ctx.note(NotChecked("security", f"Harmful files on {', '.join(without[:4])}", "Hostinger's malware scanner is not installed there."))


@HOSTINGER.check("hostinger.open-database", "security", "Website databases that any address may connect to", everywhere=False)
def open_databases(ctx: Context) -> Found:
    for account in ctx.cloud.accounts():
        for link in ctx.cloud.door.get(f"/api/hosting/v1/accounts/{account}/databases/remote-connections"):
            if link["ip"] == "%" or reaches_all([link["ip"]]):
                yield ctx.finding(
                    "hostinger.open-database",
                    "security",
                    severity="critical",
                    certainty="certain",
                    resource=link["database_name"],
                    title=f"Database {link['database_name']} accepts connections from the whole internet",
                    evidence=["Its remote access allows every address"],
                    why="Only the password stands between the internet and your data.",
                    fix="Under Databases, Remote MySQL: allow only the addresses that need it.",
                    undo="Add the old entry again.",
                )


@HOSTINGER.check("hostinger.site-no-backup", "backups", "Websites without a fresh backup", everywhere=False)
def site_backups(ctx: Context) -> Found:
    for account in ctx.cloud.accounts():
        safe, said = ctx.cloud.newest([b["created_at"] for b in ctx.cloud.door.get(f"/api/hosting/v1/accounts/{account}/backups/snapshots")])
        if not safe:
            names = [s["domain"] for s in ctx.cloud.sites() if s["username"] == account]
            yield ctx.finding(
                "hostinger.site-no-backup",
                "backups",
                severity="high",
                certainty="certain",
                title=f"No fresh backup of {', '.join(names[:3])}",
                resource=account,
                evidence=[said],
                why="A bad update or an attack can destroy the website, with no way back.",
                fix="In hPanel under Backups: make one now, and look at why the automatic ones stopped.",
                undo="Nothing to undo: a backup changes nothing.",
            )


@HOSTINGER.check("hostinger.firewall-waiting", "security", "Firewall changes that are not active yet", everywhere=False)
def firewall_waiting(ctx: Context) -> Found:
    used = {m["firewall_group_id"] for m in ctx.cloud.machines()}
    for id, wall in ctx.cloud.walls().items() if used - {None} else ():
        if id in used and wall["is_synced"] is False:
            yield ctx.finding(
                "hostinger.firewall-waiting",
                "security",
                severity="high",
                certainty="certain",
                title=f"Changes to the firewall {wall['name']} are not active",
                resource=str(id),
                evidence=["Hostinger says the firewall is not in sync with its servers"],
                why="The server still follows the old rules, whatever you see on the page.",
                fix="In hPanel, open the firewall and press Synchronize.",
                undo="Change the rules back and synchronize again.",
            )


Hostinger.more = HOSTINGER
