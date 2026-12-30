"""DigitalOcean. Formats: https://docs.digitalocean.com/reference/api/

The list of databases can contain passwords. This file picks out the fields it needs and lets go of the rest at once.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ..scan import Skip
from . import logins
from .door import Door
from .facts import Address, Certificate, Cloud, Database, Disk, Rule, Server, let_in, odd_and_watched, ports, reaches_all, summarise, system_from, when

ENGINES = {
    "pg": "PostgreSQL",
    "advanced_pg": "PostgreSQL",
    "mysql": "MySQL",
    "advanced_mysql": "MySQL",
    "mongodb": "MongoDB",
    "redis": "Redis",
    "valkey": "Valkey",
    "kafka": "Kafka",
    "opensearch": "OpenSearch",
}
DISK_GB_MONTH = 0.10  # https://docs.digitalocean.com/products/volumes/details/pricing/
FREE_ADDRESS_MONTH = 5.0  # https://docs.digitalocean.com/products/networking/reserved-ips/details/pricing/


class DigitalOcean(Cloud):
    kind, label = "digitalocean", "DigitalOcean"
    covers = ("servers", "disks", "addresses", "databases", "certificates")
    login = "In the control panel: API, Generate New Token, and choose Read Only. DigitalOcean then refuses every change made with it."
    blind = (
        ("performance", "How busy servers are", "OORTIA does not read DigitalOcean's measurements yet. A server check can: oortia connect server"),
        ("security", "Load balancers", "OORTIA does not read yet which ports they pass on to your servers."),
        ("security", "Spaces file storage", "It uses another login, which OORTIA does not know yet."),
        ("reliability", "App Platform and Kubernetes", "OORTIA does not read these at DigitalOcean yet."),
        ("upkeep", "Domains", "DigitalOcean does not sell domains. Look at the company where you bought yours."),
    )

    def __init__(self, token: str, opener: Any = None, now: datetime | None = None) -> None:
        super().__init__(now)
        reads = (r"/v2/(account|droplets|firewalls|volumes|reserved_ips|certificates|databases)", r"/v2/databases/[0-9a-f-]{36}/firewall")
        self.door = Door("https://api.digitalocean.com", reads, lambda url: {"Authorization": f"Bearer {token}"}, opener=opener)

    @classmethod
    def open(cls, name: str = "") -> DigitalOcean:
        if token := logins.digitalocean():
            return cls(token)
        raise Skip(
            "No DigitalOcean login was found on this computer.", "Sign in with DigitalOcean's own program (doctl auth init), or set DIGITALOCEAN_ACCESS_TOKEN."
        )

    def account(self) -> dict[str, Any]:
        return self._memo.get("account", lambda: self.door.get("/v2/account")["account"])

    def troubles(self) -> list[tuple[str, str]]:
        state, said = self.account()["status"], self.account().get("status_message")
        return [("your account", f"Its state is {state}" + (f": {said}" if said else ""))] if state != "active" else []

    def who(self) -> str:
        account = self.account()
        team = account.get("team") or {}
        return f"{team.get('name') or account.get('name') or 'account'} ({team.get('uuid') or account['uuid']})"

    def pages(self, what: str) -> list[dict[str, Any]]:
        found, page = [], 1
        while True:
            answer = self.door.get(f"/v2/{what}", page=page, per_page=200)
            found += (answer[what] or []) if answer else []  # nothing at all is how it can say "none"
            if not ((answer.get("links") or {}).get("pages") or {}).get("next"):
                return found
            page += 1

    def servers(self) -> list[Server]:
        droplets = self.pages("droplets")
        walls = self.pages("firewalls") if droplets else []
        found = []
        for d in droplets:
            nets = d["networks"]
            public = [n["ip_address"] for n in [*(nets.get("v4") or []), *(nets.get("v6") or [])] if n.get("type") == "public"]
            mine = [w for w in walls if d["id"] in (w.get("droplet_ids") or []) or set(w.get("tags") or []) & set(d["tags"] or [])]
            # A rule that refuses goes before every rule that allows, whichever firewall it is in.
            rules = [
                Rule(0 if r.get("action") == "deny" else 1, r.get("action") != "deny", [o], f"The firewall {w['name']}")
                for w in mine
                for r in w["inbound_rules"] or []
                if r["protocol"] == "tcp" and reaches_all(r["sources"].get("addresses") or [], public) and (o := ports(r["ports"], ""))
            ]
            image, size = d.get("image") or {}, d.get("size") or {}
            found.append(
                Server(
                    id=str(d["id"]),
                    name=d["name"],
                    where=(d.get("region") or {}).get("slug", ""),
                    running=d["status"] in ("active", "new"),
                    public=public,
                    firewall=bool(mine),
                    open=summarise(let_in(rules, odd_and_watched())),
                    backups="backups" in d["features"],
                    system=system_from(f"{image.get('distribution')} {image.get('name')}") if image.get("public") or image.get("type") == "base" else "",
                    paid_when_off=True,
                    node=any(str(t).split(":")[0] == "k8s" for t in d["tags"] or []),
                    dollars=size.get("price_monthly"),
                    price=f"${size['price_monthly']:.2f}" if size.get("price_monthly") else "",
                )
            )
        return found

    def disks(self) -> list[Disk]:
        return [
            Disk(
                id=v["id"],
                name=v["name"],
                gb=v["size_gigabytes"],
                used=bool(v["droplet_ids"]),
                where=(v.get("region") or {}).get("slug", ""),
                dollars=round(v["size_gigabytes"] * DISK_GB_MONTH, 2),
            )
            for v in self.pages("volumes")
        ]

    def addresses(self) -> list[Address]:
        return [
            Address(id=a["ip"], ip=a["ip"], used=bool(a["droplet"]), where=(a.get("region") or {}).get("slug", ""), dollars=FREE_ADDRESS_MONTH)
            for a in self.pages("reserved_ips")
        ]

    def databases(self) -> list[Database]:
        def look(db: dict[str, Any]) -> Database:
            rules = self.door.get(f"/v2/databases/{db['id']}/firewall").get("rules")
            wide = [r["value"] for r in rules or [] if r["type"] == "ip_addr" and reaches_all([r["value"]])]
            return Database(
                id=db["id"],
                name=db["name"],
                engine=f"{ENGINES.get(db['engine'], db['engine'])} {db.get('version', '')}".strip(),
                where=db.get("region", ""),
                everyone=None if rules is None else not rules or bool(wide),
                proof="It has no trusted sources, so every address may connect" if rules == [] else f"Its trusted sources contain {wide[0]}" if wide else "",
                backups=True if db["engine"] not in ("redis", "valkey", "kafka") else None,
                copies=db.get("num_nodes"),
                ends=when(db.get("version_end_of_life")),
                ends_says="DigitalOcean",
            )

        return self.each(self.door.get("/v2/databases").get("databases") or [], look)  # this list has no pages

    def certificates(self) -> list[Certificate]:
        return [
            Certificate(
                id=c["id"],
                name=", ".join(c.get("dns_names") or []) or c["name"],
                ends=when(c.get("not_after")),
                renews=c.get("type") == "lets_encrypt",
                trouble="DigitalOcean could not check that the domain is yours" if c.get("state") == "error" else "",
            )
            for c in self.pages("certificates")
        ]
