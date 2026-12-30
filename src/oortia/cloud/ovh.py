"""OVHcloud: rented servers, Public Cloud and domains. Formats: https://api.ovh.com/console/

Every request is signed, so that the secret itself never travels.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from datetime import datetime
from typing import Any
from urllib.parse import quote

from ..scan import Skip
from . import logins
from .door import Door, Refused
from .facts import Bucket, Cloud, Database, Disk, Open, Rented, Rule, Server, engine_ends, let_in, odd_and_watched, reaches_all, summarise, system_from, when

HOMES = {"ovh-eu": "https://api.eu.ovhcloud.com", "ovh-ca": "https://api.ca.ovhcloud.com", "ovh-us": "https://api.us.ovhcloud.com"}
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_NODE = re.compile(r"^nodepool-|-node-[0-9a-f]{6}$")  # how OVH names the servers of its Kubernetes
_DOMAIN_TROUBLE = {
    "registry_suspended": "The registry has suspended it",
    "technical_suspended": "OVH has suspended it for a technical reason",
    "dispute": "Someone disputes who owns it",
    "expired": "It has run out",
    "pending_delete": "It will be deleted",
    "restorable": "It has ended, and can be brought back only for a short time",
}
READS = (
    r"/1\.0/auth/(time|details)",
    r"/1\.0/(vps|dedicated/server|domain|cloud/project)",
    rf"/1\.0/(vps|dedicated/server|domain|cloud/project)/{_NAME}",
    rf"/1\.0/(vps|dedicated/server)/{_NAME}/(serviceInfos|ips)",
    rf"/1\.0/vps/{_NAME}/(automatedBackup|images/current)",
    r"/1\.0/ip/[0-9.]+/\d+/firewall(/[0-9.]+(/rule(/\d+)?)?)?",
    rf"/1\.0/cloud/project/{_NAME}/(instance|volume|storage|region|database/service)",
    rf"/1\.0/cloud/project/{_NAME}/database/service/[0-9a-f-]+",
    rf"/1\.0/cloud/project/{_NAME}/region/{_NAME}/workflow/backup",
)


class OVH(Cloud):
    kind, label = "ovh", "OVHcloud"
    covers = ("servers", "disks", "databases", "buckets", "rented")
    login = (
        "Open https://api.ovh.com/createToken/ (or the one for Canada or the US), and allow only GET on the path /*. "
        "Put the three values in the file .ovh.conf, as OVH's own tools do. OVH then refuses every change made with it."
    )
    blind = (
        ("performance", "How busy servers are", "OORTIA does not read OVH's measurements yet. A server check can: oortia connect server"),
        ("cost", "Your bill", "OORTIA does not read OVH's bills yet."),
        ("security", "IPv6 addresses of rented servers", "OVH's network firewall only works for IPv4. A firewall inside the server must protect the rest."),
        ("security", "Load balancers", "OORTIA does not read yet which ports they pass on to your servers."),
        ("security", "Web hosting, Kubernetes, S3 storage and private networks", "OORTIA does not read these at OVH yet."),
    )

    def __init__(self, login: dict[str, str], opener: Any = None, now: datetime | None = None) -> None:
        super().__init__(now)
        home = HOMES.get(login["endpoint"])
        if not home:
            raise Skip(f"OORTIA does not know the OVH endpoint {login['endpoint'][:40]!r}.", f"Use one of: {', '.join(HOMES)}")

        def sign(url: str) -> dict[str, str]:
            application = {"X-Ovh-Application": login["application_key"]}
            if url.endswith("/auth/time"):
                return application
            at = str(int(time.time()) + self._memo.get("clock", lambda: int(self.door.get("/1.0/auth/time")) - int(time.time())))
            words = "+".join([login["application_secret"], login["consumer_key"], "GET", url, "", at])
            mark = "$1$" + hashlib.sha1(words.encode()).hexdigest()  # noqa: S324 - the way OVH wants it
            return application | {"X-Ovh-Consumer": login["consumer_key"], "X-Ovh-Timestamp": at, "X-Ovh-Signature": mark}

        self.door = Door(home, READS, sign, opener=opener)

    @classmethod
    def open(cls, name: str = "") -> OVH:
        if login := logins.ovh():
            return cls(login)
        raise Skip("No OVH login was found on this computer.", "To make one that can only read, see: oortia policy ovh")

    def details(self) -> dict[str, Any]:
        return self._memo.get("details", lambda: self.door.get("/1.0/auth/details"))

    def who(self) -> str:
        return self.details()["account"]

    def warning(self) -> str:
        routes = self.details().get("allowedRoutes")
        if routes is None:
            return "OVH does not say what this key may do. Use one that only allows GET: oortia policy ovh"
        return "This key can also change things. A key that only allows GET is safer: oortia policy ovh" if any(r["method"] != "GET" for r in routes) else ""

    def read(self, path: str, missing: Any = None) -> Any:
        """`missing` is the answer for something that is not there, when that is normal."""
        try:
            return self.door.get("/1.0" + path)
        except Refused as error:
            if error.status == 404 and missing is not None:
                return missing
            raise

    def every_project(self) -> list[dict[str, Any]]:
        return self._memo.get("projects", lambda: self.each(self.read("/cloud/project"), lambda p: self.read(f"/cloud/project/{p}")))

    def projects(self) -> list[str]:
        return [p["project_id"] for p in self.every_project() if p["status"] == "ok"]

    def troubles(self) -> list[tuple[str, str]]:
        stopped = [p for p in self.every_project() if p["status"] == "suspended"]
        return [(f"the project {p.get('description') or p['project_id']}", "OVH has suspended it. OORTIA could not look inside") for p in stopped]

    def in_projects(self, what: str) -> list[tuple[str, dict[str, Any]]]:
        def fetch() -> list[tuple[str, dict[str, Any]]]:
            return [(p, item) for p in self.projects() for item in self.read(f"/cloud/project/{p}/{what}")]

        return self._memo.get(("in projects", what), fetch)

    def wall(self, blocks: list[str]) -> tuple[bool | None, list[Open], str]:
        """OVH's network firewall in front of a rented server: (does it work, what it lets in, an address without it)."""
        opened: list[Open] = []
        nets, unsure = [ipaddress.ip_network(b) for b in blocks if ":" not in b], False
        if not nets:
            return False, [], ""
        for net in nets:
            block = f"/ip/{quote(str(net), safe='')}/firewall"
            covered = self.read(block, missing=False)
            if covered is False or net.num_addresses > 256:
                unsure = True
                continue
            for ip in map(str, net):
                if ip not in covered or not self.read(f"{block}/{ip}")["enabled"]:
                    return False, [], ip
                opened += self._lets_in(block, ip)
        return None if unsure else True, list({(o.first, o.last): o for o in opened}.values()), ""

    def _lets_in(self, block: str, ip: str) -> list[Open]:
        rules, stops = [], False
        for number in self.read(f"{block}/{ip}/rule"):
            r = self.read(f"{block}/{ip}/rule/{number}")
            if (
                r["protocol"] not in ("tcp", "ipv4")
                or not reaches_all([r["source"]])
                or "established" in str(r.get("tcpOption")).lower()
                or r.get("sourcePort")
            ):
                continue
            seen = [int(n) for n in re.findall(r"\d+", str(r.get("destinationPort") or ""))] or [1, 65535]
            stops |= r["action"] == "deny" and seen == [1, 65535]
            rules.append(Rule(r["sequence"], r["action"] == "permit", [Open(seen[0], seen[-1], "")], "OVH's network firewall"))
        if not stops:  # OVH lets everything through that no rule stops
            rules.append(Rule(10_000, True, [Open(1, 65535, "")], "OVH's network firewall has no rule that stops the rest, so it"))
        return summarise(let_in(rules, odd_and_watched()))

    def servers(self) -> list[Server]:
        return self.each(self.read("/vps"), self._vps) + self.each(self.read("/dedicated/server"), self._metal) + self._instances()

    def _vps(self, id: str) -> Server:
        v, ips = self.read(f"/vps/{id}"), self.read(f"/vps/{id}/ips")
        on, opened, bare = self.wall(ips)
        copy = self.read(f"/vps/{id}/automatedBackup", missing={"state": "disabled"})
        return Server(
            id=id,
            name=v.get("displayName") or id,
            where=v.get("zone") or "",
            running=v["state"] not in ("stopped", "stopping"),
            public=ips,
            firewall=on,
            bare=bare,
            open=opened,
            backups=copy["state"] == "enabled",
            backup_proof="OVH's automatic backup is off for it",
            paid_when_off=True,
            system=system_from(self.read(f"/vps/{id}/images/current", missing={}).get("name")),
            trouble="It is in rescue mode"
            if v["state"] == "rescued"
            else f"OVH has locked it: {v['lockStatus'].get('reason')}"
            if (v.get("lockStatus") or {}).get("locked")
            else "",
        )

    def _metal(self, id: str) -> Server:
        d, blocks = self.read(f"/dedicated/server/{id}"), self.read(f"/dedicated/server/{id}/ips")
        on, opened, bare = self.wall(blocks)
        words = {
            "error": "OVH reports an error on it",
            "hacked": "OVH says it was broken into",
            "hackedBlocked": "OVH says it was broken into, and has blocked it",
        }
        return Server(
            id=id,
            name=(d.get("iam") or {}).get("displayName") or id,
            where=d.get("region") or "",
            running=d["powerState"] == "poweron",
            public=[d["ip"], *(b.removesuffix("/32") for b in blocks if b.removesuffix("/32") != d["ip"])],
            firewall=on,
            bare=bare,
            open=opened,
            system=system_from(d["os"]),
            paid_when_off=True,
            trouble=words.get(d["state"], ""),
        )

    def _instances(self) -> list[Server]:
        machines = self.in_projects("instance")
        kept = set()
        for project, region in sorted({(p, i["region"]) for p, i in machines}):
            kept |= {b["instanceId"] for b in self.read(f"/cloud/project/{project}/region/{region}/workflow/backup", missing=[])}
        # `firewall` stays unknown: this part of OVH's API does not show the security groups.
        return [
            Server(
                id=i["id"],
                name=i["name"],
                where=i["region"],
                running=i["status"] in ("ACTIVE", "BUILD", "REBOOT", "HARD_REBOOT", "RESCUE", "RESCUED"),
                public=[a["ip"] for a in i.get("ipAddresses") or [] if a["type"] == "public"],
                backups=i["id"] in kept,
                backup_proof="No automatic backup is planned for it",
                system=system_from((i.get("image") or {}).get("name")),
                paid_when_off=i["status"] in ("SHUTOFF", "STOPPED", "PAUSED", "SUSPENDED"),
                trouble="OVH reports an error on it" if i["status"] == "ERROR" else "It is in rescue mode" if i["status"] in ("RESCUE", "RESCUED") else "",
                node=bool(_NODE.search(i["name"])),
            )
            for _, i in machines
        ]

    def disks(self) -> list[Disk]:
        return [
            Disk(id=v["id"], name=v.get("name") or v["id"], gb=v["size"], used=bool(v["attachedTo"]), where=v["region"]) for _, v in self.in_projects("volume")
        ]

    def buckets(self) -> list[Bucket]:
        websites = [b["name"] for _, b in self.in_projects("storage") if b.get("containerType") == "static"]
        if websites:
            self.note(
                "security", f"File storage used as a website: {', '.join(websites[:4])}", "It is public on purpose. Make sure that nothing private is in it."
            )
        return [
            Bucket(
                id=b["id"],
                name=b["name"],
                where=b["region"],
                everyone=b["containerType"] == "public" if b.get("containerType") else None,
                proof="Its type is public",
                keeps_deleted=None,
            )
            for _, b in self.in_projects("storage")
            if b.get("containerType") != "static"
        ]

    def databases(self) -> list[Database]:
        def look(pair: tuple[str, str]) -> Database:
            db = self.read(f"/cloud/project/{pair[0]}/database/service/{pair[1]}")
            wide = [r["ip"] for r in db["ipRestrictions"] or [] if reaches_all([r["ip"]])]
            engine = f"{ {'postgresql': 'PostgreSQL', 'mysql': 'MySQL', 'mongodb': 'MongoDB'}.get(db['engine'], db['engine']) } {db['version']}"
            ends, says = engine_ends(engine)
            places, keeps_data = (db["backups"] or {}).get("regions"), db["engine"] in ("postgresql", "mysql", "mongodb")
            return Database(
                id=db["id"],
                name=db.get("description") or db["id"],
                engine=engine,
                where=db.get("openstackRegion") or "",
                everyone=bool(wide) and db["networkType"] == "public",
                proof=f"Its allowed addresses contain {wide[0]}" if wide else "",
                backups=True if places else False if keeps_data and db["backups"] is not None else None,
                copies=db["nodeNumber"],
                protected=db["deletionProtection"],
                ends=ends,
                ends_says=says,
                trouble=f"Its state is {db['status']}" if db["status"].startswith("ERROR") else "",
            )

        return self.each(self.in_projects("database/service"), look)

    def rented(self) -> list[Rented]:
        def domain(id: str) -> Rented:
            d = self.read(f"/domain/{id}")
            lock = {"locked": True, "locking": True, "unlocked": False, "unlocking": False}.get(d["transferLockStatus"] or "")
            return Rented(
                id=id,
                name=id,
                what="domain",
                ends=when(d["expirationDate"]),
                renews=d["renewalState"] == "automatic_renew",
                locked=lock,
                trouble=_DOMAIN_TROUBLE.get(d["state"], "")
                or ("OVH has suspended it" if d["suspensionState"] == "suspended" else "Its renewal is not paid" if d["renewalState"] == "unpaid" else ""),
            )

        def service(path: str) -> Rented:
            s = self.read(f"{path}/serviceInfos")
            if (plan := s["renew"]) is not None:
                renews = bool(plan.get("automatic") or plan.get("forced")) and not plan.get("deleteAtExpiration")
            else:  # only the type tells something then
                renews = True if s["renewalType"].startswith("automatic") else False if s["renewalType"] == "manual" else None
            late = {"expired": "It has run out", "unPaid": "It is not paid", "pendingDebt": "An old bill is not paid"}.get(s["status"], "")
            return Rented(id=s["domain"], name=s["domain"], what="service", ends=when(s["expiration"]), renews=renews, trouble=late)

        paths = [f"/{kind}/{id}" for kind in ("vps", "dedicated/server") for id in self.read(f"/{kind}")]
        return self.each(self.read("/domain"), domain) + self.each(paths, service)
