"""Hetzner Cloud. Formats: https://docs.hetzner.cloud/cloud.spec.json"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ..scan import Skip
from . import logins
from .door import Door
from .facts import Address, Certificate, Cloud, Disk, Server, ports, reaches_all, system_from, when


class Hetzner(Cloud):
    kind, label = "hetzner", "Hetzner"
    covers = ("servers", "disks", "addresses", "certificates")
    login = "In the Hetzner console: open the project, Security, API tokens, Generate, and choose Read. Hetzner then refuses every change made with it."
    blind = (
        ("performance", "How busy servers are", "OORTIA does not read Hetzner's measurements yet. A server check can: oortia connect server"),
        ("cost", "Your bill", "Hetzner does not show it to programs."),
        ("security", "Load balancers", "OORTIA does not read yet which ports they pass on to your servers."),
        ("security", "Hetzner's Object Storage and dedicated servers", "They use other logins, which OORTIA does not know yet."),
    )

    def __init__(self, token: str, opener: Any = None, now: datetime | None = None) -> None:
        super().__init__(now)
        self._token = token
        reads = (r"/v1/(servers|firewalls|volumes|primary_ips|floating_ips|certificates|pricing)",)
        self.door = Door("https://api.hetzner.cloud", reads, lambda url: {"Authorization": f"Bearer {token}"}, opener=opener)

    @classmethod
    def open(cls, name: str = "") -> Hetzner:
        if token := logins.hetzner():
            return cls(token)
        raise Skip("No Hetzner login was found on this computer.", "Sign in with Hetzner's own program (hcloud context create), or set HCLOUD_TOKEN.")

    def who(self) -> str:
        self.door.get("/v1/servers", per_page=1)  # proves that the key works
        return f"project of key {logins.fingerprint(self._token)}"  # Hetzner does not say which project it is

    def warning(self) -> str:
        return "Hetzner does not say which project a key belongs to, or whether it can only read. Use a key made with the choice Read."

    def pages(self, what: str) -> list[dict[str, Any]]:
        found, page = [], 1
        while page:
            answer = self.door.get(f"/v1/{what}", page=page, per_page=50)
            found += answer[what]
            page = ((answer.get("meta") or {}).get("pagination") or {}).get("next_page")
        return found

    def servers(self) -> list[Server]:
        machines = self.pages("servers")
        walls = {f["id"]: f for f in self.pages("firewalls")} if machines else {}
        currency = self.door.get("/v1/pricing")["pricing"]["currency"] if machines else ""
        found = []
        for m in machines:
            net, place = m["public_net"], (m.get("location") or {}).get("name", "")
            cards = [c for c in (net.get("ipv4"), net.get("ipv6")) if c]
            public = [c["ip"] for c in cards]
            mine = [walls[f["id"]] for f in net["firewalls"]]
            opened = [
                o
                for wall in mine
                for rule in wall["rules"]
                if rule["direction"] == "in"
                and rule["protocol"] == "tcp"
                and reaches_all(rule.get("source_ips") or [], public)
                and (o := ports(rule["port"], f"The firewall {wall['name']}"))
            ]
            price = next((p["price_monthly"]["net"] for p in m["server_type"].get("prices") or [] if p["location"] == place), None)
            image = m["image"] or {}
            found.append(
                Server(
                    id=str(m["id"]),
                    name=m["name"],
                    where=place,
                    running=m["status"] not in ("off", "stopping", "deleting"),
                    public=public,
                    firewall=bool(mine),
                    open=opened,
                    backups=bool(m["backup_window"]),
                    protected=m["protection"]["delete"],
                    system=system_from(f"{image.get('os_flavor')} {image.get('os_version')}"),
                    paid_when_off=True,
                    node=any(str(label).startswith("hcloud/node-group") for label in m.get("labels") or {}),
                    dollars=float(price) if price and currency == "USD" else None,
                    price=f"{float(price):.2f} {currency} without tax" if price else "",
                    trouble="Hetzner has blocked its internet address" if any(c.get("blocked") for c in cards) else "",
                )
            )
        return found

    def disks(self) -> list[Disk]:
        return [
            Disk(id=str(v["id"]), name=v["name"], gb=int(v["size"]), used=v["server"] is not None, where=v["location"]["name"]) for v in self.pages("volumes")
        ]

    def addresses(self) -> list[Address]:
        found = [
            Address(id=str(a["id"]), ip=a["ip"], used=a["assignee_id"] is not None, where=a["location"]["name"])
            for a in self.pages("primary_ips")
            if a["type"] == "ipv4"
        ]  # IPv6 costs nothing
        return found + [
            Address(id=str(a["id"]), ip=a["ip"], used=a["server"] is not None, where=a["home_location"]["name"]) for a in self.pages("floating_ips")
        ]

    def certificates(self) -> list[Certificate]:
        found = []
        for c in self.pages("certificates"):
            state = c.get("status") or {}
            failed = "failed" in (state.get("issuance"), state.get("renewal"))
            said = (state.get("error") or {}).get("message") or "no reason given"
            found.append(
                Certificate(
                    id=str(c["id"]),
                    name=", ".join(c.get("domain_names") or []) or c["name"],
                    ends=when(c.get("not_valid_after")),
                    renews=c.get("type") == "managed" and not failed,
                    trouble=f"Hetzner could not renew it: {said}" if failed else "",
                )
            )
        return found
