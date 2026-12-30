"""Microsoft Azure, one subscription at a time.

Nearly everything comes from two fixed questions to Azure Resource Graph, Azure's own list of what exists.
https://learn.microsoft.com/azure/governance/resource-graph/reference/supported-tables-resources
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any

from ..scan import Skip
from . import logins
from .door import Door
from .facts import (
    Address,
    Bucket,
    Cloud,
    Database,
    Disk,
    Open,
    Rule,
    Server,
    applies_to,
    engine_ends,
    let_in,
    odd_and_watched,
    ports,
    reaches_all,
    summarise,
    system_from,
    when,
)

_ID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_IN_GROUP = rf"/subscriptions/{_ID}/resourceGroups/[\w().-]+/providers"
TYPES = (
    "microsoft.compute/virtualmachines",
    "microsoft.compute/disks",
    "microsoft.network/networkinterfaces",
    "microsoft.network/networksecuritygroups",
    "microsoft.network/publicipaddresses",
    "microsoft.network/virtualnetworks",
    "microsoft.storage/storageaccounts",
    "microsoft.dbforpostgresql/flexibleservers",
    "microsoft.dbformysql/flexibleservers",
    "microsoft.sql/servers",
)
EVERYTHING = f"resources | where type in~ ({', '.join(repr(t) for t in TYPES)}) | project id, name, type, kind, location, sku, managedBy, properties"
BACKUPS = (
    "recoveryservicesresources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' "
    "| project id = tolower(tostring(properties.sourceResourceId)), state = tostring(properties.protectionState)"
)
WORKING = ("Protected", "IRPending")  # the second one waits for its first backup
DATABASES = {
    "microsoft.dbforpostgresql/flexibleservers": ("PostgreSQL", "2024-08-01"),
    "microsoft.dbformysql/flexibleservers": ("MySQL", "2023-12-30"),
    "microsoft.sql/servers": ("SQL Server", "2021-11-01"),
}


class Azure(Cloud):
    kind, label = "azure", "Azure"
    covers = ("servers", "disks", "addresses", "databases", "buckets")
    part = "subscription"
    login = "The role Reader on the subscription is enough. Azure then refuses every change made with it."
    blind = (
        ("performance", "How busy servers are", "OORTIA does not read Azure's measurements yet. A server check can: oortia connect server"),
        ("cost", "Your bill", "OORTIA does not read Azure's costs yet."),
        ("security", "Who has which role, Key Vault, and passwords in app settings", "OORTIA does not read these at Azure yet."),
        ("security", "Load balancers and gateways", "OORTIA does not read yet which ports they pass on to your servers."),
        ("security", "SQL Managed Instance", "OORTIA reads single SQL servers, PostgreSQL and MySQL only."),
        ("reliability", "Kubernetes, App Service, Functions, Cosmos DB and scale sets", "OORTIA does not read these at Azure yet."),
    )

    def __init__(self, subscription: str, token: str, opener: Any = None, now: datetime | None = None) -> None:
        super().__init__(now)
        if not re.fullmatch(_ID, subscription):
            raise Skip(f"{subscription[:60]!r} is not an Azure subscription ID.", "Run: az account show --query id")
        self.subscription = subscription
        reads = (
            rf"/subscriptions/{_ID}",
            rf"/subscriptions/{_ID}/providers/Microsoft\.Authorization/locks",
            rf"{_IN_GROUP}/Microsoft\.(DBforPostgreSQL/flexibleServers|DBforMySQL/flexibleServers|Sql/servers)/[\w-]+/firewallRules",
            rf"{_IN_GROUP}/Microsoft\.Storage/storageAccounts/[a-z0-9]+/blobServices/default(/containers)?",
        )
        question = (r"/providers/Microsoft\.ResourceGraph/resources",)
        self.door = Door("https://management.azure.com", reads, lambda url: {"Authorization": f"Bearer {token}"}, question, opener)

    @classmethod
    def open(cls, name: str = "") -> Azure:
        token, subscription = logins.azure(name)
        return cls(name or subscription, token)

    @classmethod
    def usual(cls) -> str:
        return logins.azure()[1]

    def about(self) -> dict[str, Any]:
        return self._memo.get("about", lambda: self.door.get(f"/subscriptions/{self.subscription}", **{"api-version": "2022-12-01"}))

    def troubles(self) -> list[tuple[str, str]]:
        words = {"PastDue": "A bill is not paid", "Warned": "Azure will stop it soon", "Disabled": "Azure has stopped it", "Deleted": "It was deleted"}
        state = self.about()["state"]
        return [(f"the subscription {self.about()['displayName']}", words.get(state, f"Its state is {state}"))] if state != "Enabled" else []

    def who(self) -> str:
        about = self.about()
        return f"{about['displayName']} ({about['subscriptionId']})"

    def ask(self, question: str) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        options: dict[str, Any] = {"resultFormat": "objectArray", "$top": 1000}
        while True:
            body = {"subscriptions": [self.subscription], "query": question, "options": options}
            answer = self.door.ask("/providers/Microsoft.ResourceGraph/resources", body, **{"api-version": "2022-10-01"})
            found += answer["data"]
            if not answer.get("$skipToken"):
                if str(answer.get("resultTruncated")).lower() == "true":
                    raise Skip("Azure cut its list short.", "Repeat the check.")
                return found
            options = options | {"$skipToken": answer["$skipToken"]}

    def of(self, type: str) -> list[dict[str, Any]]:
        everything = self._memo.get("everything", lambda: self.ask(EVERYTHING))
        return [r for r in everything if r["type"].lower() == type]

    def by_id(self, type: str) -> dict[str, dict[str, Any]]:
        return {r["id"].lower(): r for r in self.of(type)}

    def locked(self, id: str) -> bool:
        def fetch() -> list[str]:
            path = f"/subscriptions/{self.subscription}/providers/Microsoft.Authorization/locks"
            locks = self.door.get(path, **{"api-version": "2016-09-01"})["value"]
            return [k["id"].lower().split("/providers/microsoft.authorization/")[0] for k in locks]

        return any(id.lower() == place or id.lower().startswith(place + "/") for place in self._memo.get("locks", fetch))

    def _wall(self, group: dict[str, Any], public: list[str], config: dict[str, Any]) -> list[Open]:
        """What this security group lets in to one address (`config`) of a network card."""
        groups, inside, rules = {g["id"].lower() for g in config.get("applicationSecurityGroups") or []}, config.get("privateIPAddress"), []
        for r in (group.get("properties") or {}).get("securityRules") or []:
            p = r["properties"]
            sources = [p.get("sourceAddressPrefix"), *(p.get("sourceAddressPrefixes") or [])]
            targets = [t for t in (p.get("destinationAddressPrefix"), *(p.get("destinationAddressPrefixes") or [])) if t]
            to = {g["id"].lower() for g in p.get("destinationApplicationSecurityGroups") or []}
            if (to and not to & groups) or (targets and inside and not applies_to(targets, inside)):
                continue  # this rule is about other servers
            if p["direction"] == "Inbound" and str(p["protocol"]).lower() in ("tcp", "*") and reaches_all([s for s in sources if s], public):
                wanted = [w for w in (p.get("destinationPortRange"), *(p.get("destinationPortRanges") or [])) if w]
                rules.append(Rule(p["priority"], p["access"] == "Allow", [o for w in wanted if (o := ports(w, ""))], f"The security group {group['name']}"))
        return let_in(rules, odd_and_watched())

    def servers(self) -> list[Server]:
        machines = self.of("microsoft.compute/virtualmachines")
        if not machines:
            return []
        cards, addresses = self.by_id("microsoft.network/networkinterfaces"), self.by_id("microsoft.network/publicipaddresses")
        groups = self.by_id("microsoft.network/networksecuritygroups")
        subnets = {
            s["id"].lower(): s.get("properties") or {} for v in self.of("microsoft.network/virtualnetworks") for s in v["properties"].get("subnets") or []
        }
        kept: dict[str, str] = {}
        for backup in self.ask(BACKUPS):  # the same server can be in several vaults
            if kept.get(backup["id"]) not in WORKING:
                kept[backup["id"]] = backup.get("state") or ""
        found = []
        for m in machines:
            p = m["properties"]
            public, opened, walls = [], [], []  # a wall is None if this login may not see everything on the way
            for ref in (p.get("networkProfile") or {}).get("networkInterfaces") or []:
                card = (cards.get(ref["id"].lower()) or {}).get("properties")
                if card is None:
                    walls.append(None)
                    continue
                for config in card.get("ipConfigurations") or []:
                    link = ((config["properties"].get("publicIPAddress") or {}).get("id") or "").lower()
                    if not link:
                        continue
                    address, subnet = addresses.get(link), subnets.get(((config["properties"].get("subnet") or {}).get("id") or "").lower())
                    if address is None or subnet is None:
                        walls.append(None)
                        continue
                    ip = (address.get("properties") or {}).get("ipAddress")
                    public.append(ip or "an address that changes")
                    near = [g["id"].lower() for g in (card.get("networkSecurityGroup"), subnet.get("networkSecurityGroup")) if g]
                    if any(g not in groups for g in near):
                        walls.append(None)
                        continue
                    mine = [groups[g] for g in near]
                    standard = ((address.get("sku") or {}).get("name") or "").lower().startswith("standard")
                    walls.append(bool(mine) or standard)  # a Standard address is closed until a group opens it
                    if mine:  # every group on the way must agree
                        lists = [self._wall(g, [ip] if ip else [], config["properties"]) for g in mine]
                        opened += summarise([o for o in lists[0] if all(any(o.first == x.first for x in other) for other in lists[1:])])
            view = ((p.get("extended") or {}).get("instanceView")) or {}
            power = ((view.get("powerState") or {}).get("code") or "").rsplit("/", 1)[-1]
            image = (p.get("storageProfile") or {}).get("imageReference") or {}
            found.append(
                Server(
                    id=m["id"],
                    name=m["name"],
                    where=m["location"],
                    running=power not in ("stopped", "deallocated", "deallocating", "stopping") if power else None,
                    public=public,
                    firewall=False if False in walls else None if None in walls else True,
                    open=opened,
                    backups=state in WORKING if (state := kept.get(m["id"].lower(), "none")) else None,
                    backup_proof="No Azure Backup vault holds it" if state == "none" else f"Azure Backup does not work for it. Its state is {state}",
                    protected=self.locked(m["id"]),
                    system=system_from(f"{view.get('osName')} {view.get('osVersion')}") or system_from(f"{image.get('offer')} {image.get('sku')}"),
                    paid_when_off=power == "stopped",  # only a "deallocated" server is free
                    trouble="Azure could not finish the last change to it" if p.get("provisioningState") == "Failed" else "",
                )
            )
        return found

    def disks(self) -> list[Disk]:
        return [
            Disk(
                id=d["id"],
                name=d["name"],
                gb=int(d["properties"].get("diskSizeGB") or 0),
                where=d["location"],
                since=when(d["properties"].get("LastOwnershipUpdateTime")),
                used=bool(d.get("managedBy")) or d["properties"].get("diskState") not in ("Unattached", None),
            )
            for d in self.of("microsoft.compute/disks")
        ]

    def addresses(self) -> list[Address]:
        return [
            Address(
                id=a["id"],
                ip=a["properties"].get("ipAddress") or a["name"],
                where=a["location"],
                used=any(a["properties"].get(k) for k in ("ipConfiguration", "natGateway")) or not a["properties"].get("ipAddress"),  # no number: free
            )
            for a in self.of("microsoft.network/publicipaddresses")
        ]

    def databases(self) -> list[Database]:
        def look(db: dict[str, Any]) -> Database:
            name, version = DATABASES[db["type"].lower()]
            p, sql = db["properties"], name == "SQL Server"
            place = p if sql else p.get("network") or {}
            wide: list[str] = []
            if place.get("publicNetworkAccess", "Enabled") == "Enabled":
                for rule in self.door.get(self._path(db["id"]) + "/firewallRules", **{"api-version": version})["value"]:
                    first, last = rule["properties"]["startIpAddress"], rule["properties"]["endIpAddress"]
                    if int(ipaddress.ip_address(last)) - int(ipaddress.ip_address(first)) >= 2**31 - 1:
                        wide.append(f"Its firewall rule {rule['name']} allows {first} to {last}")
            engine = name if sql else f"{name} {p.get('version')}"
            ends, says = engine_ends(engine)
            spare, copy = (p.get("highAvailability") or {}).get("mode"), p.get("replicationRole") in ("AsyncReplica", "GeoAsyncReplica", "Replica")
            return Database(
                id=db["id"],
                name=db["name"],
                engine=engine,
                where=db["location"],
                everyone=bool(wide),
                proof=wide[0] if wide else "",
                backups=True,
                copies=2 if sql or copy or spare not in (None, "Disabled", "NotEnabled") else 1,
                protected=self.locked(db["id"]),
                ends=ends,
                ends_says=says,
            )

        return self.each([d for t in DATABASES for d in self.of(t)], look)

    @staticmethod
    def _path(id: str) -> str:
        """Azure's list may write the same ID with other capitals. The door only knows one way."""
        names = {
            "subscriptions": "subscriptions",
            "resourcegroups": "resourceGroups",
            "providers": "providers",
            "microsoft.dbforpostgresql": "Microsoft.DBforPostgreSQL",
            "microsoft.dbformysql": "Microsoft.DBforMySQL",
            "microsoft.sql": "Microsoft.Sql",
            "microsoft.storage": "Microsoft.Storage",
            "flexibleservers": "flexibleServers",
            "servers": "servers",
            "storageaccounts": "storageAccounts",
        }
        parts = id.split("/")
        return "/".join(names.get(part.lower(), part) if n in (1, 3, 5, 6, 7) else part for n, part in enumerate(parts))

    def buckets(self) -> list[Bucket]:
        def look(account: dict[str, Any]) -> Bucket:
            p, path = account["properties"], self._path(account["id"]) + "/blobServices/default"
            settings = self.door.get(path, **{"api-version": "2023-05-01"})["properties"]
            public: list[str] = []
            if (
                p.get("allowBlobPublicAccess") is not False
                and p.get("publicNetworkAccess") != "Disabled"
                and (p.get("networkAcls") or {}).get("defaultAction") != "Deny"
            ):
                boxes = self.door.get(path + "/containers", **{"api-version": "2023-05-01"})
                public = [b["name"] for b in boxes["value"] if (b["properties"].get("publicAccess") or "None") != "None"]
            answers = [(settings.get("deleteRetentionPolicy") or {}).get("enabled"), settings.get("isVersioningEnabled")]
            keeps = True if True in answers else False if False in answers else None
            return Bucket(
                id=account["id"],
                name=account["name"],
                where=account["location"],
                everyone=bool(public),
                keeps_deleted=keeps,
                proof=f"Public containers: {', '.join(public[:4])}",
            )

        return self.each([a for a in self.of("microsoft.storage/storageaccounts") if (a.get("kind") or "") != "FileStorage"], look)
