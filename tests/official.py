"""Compares the pretend clouds, and every field that OORTIA reads, with the companies' own descriptions.

Needs the internet, so it is not part of the normal tests. Run it by hand: python tests/official.py
It finds two kinds of mistake: a pretend answer that no real cloud would give, and a field OORTIA reads that does not exist.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
from pretend import WORLDS, Refuse, cloud  # noqa: E402

AZURE = "https://raw.githubusercontent.com/Azure/azure-rest-api-specs/main/specification/"
SPECS = {
    "hetzner": "https://docs.hetzner.cloud/cloud.spec.json",
    "digitalocean": "https://api-engineering.nyc3.cdn.digitaloceanspaces.com/spec-ci/DigitalOcean-public.v2.yaml",
    "hostinger": "https://raw.githubusercontent.com/hostinger/api/main/openapi.json",
    **{f"ovh {n}": f"https://eu.api.ovh.com/1.0/{n}.json" for n in ("cloud", "vps", "domain", "ip", "auth", "dedicated/server")},
    **{f"google {n}": f"https://{n}.googleapis.com/$discovery/rest?version=v{2 if n == 'apikeys' else 1}"
       for n in ("compute", "sqladmin", "storage", "cloudresourcemanager", "iam", "run", "apikeys", "cloudbilling", "billingbudgets")},
    "azure graph": AZURE + "resourcegraph/resource-manager/Microsoft.ResourceGraph/ResourceGraph/stable/2022-10-01/resourcegraph.json",
    "azure compute": AZURE + "compute/resource-manager/Microsoft.Compute/Compute/stable/2026-04-01/ComputeRP.json",
    "azure disk": AZURE + "compute/resource-manager/Microsoft.Compute/Compute/stable/2025-01-02/DiskRP.json",
    **{f"azure {n}": AZURE + f"network/resource-manager/Microsoft.Network/Network/stable/2025-01-01/{n}.json" for n in ("networkInterface", "networkSecurityGroup", "publicIpAddress", "virtualNetwork")},
    **{f"azure {n}": AZURE + f"storage/resource-manager/Microsoft.Storage/Storage/stable/2023-05-01/{n}.json" for n in ("storage", "blob")},
    "azure postgres": AZURE + "postgresql/resource-manager/Microsoft.DBforPostgreSQL/PostgreSql/stable/2024-08-01/FlexibleServers.json",
    "azure postgres rules": AZURE + "postgresql/resource-manager/Microsoft.DBforPostgreSQL/PostgreSql/stable/2024-08-01/FirewallRules.json",
    "azure mysql rules": AZURE + "mysql/resource-manager/Microsoft.DBforMySQL/FlexibleServers/stable/2023-12-30/FirewallRules.json",
    "azure sql rules": AZURE + "sql/resource-manager/Microsoft.Sql/SQL/stable/2021-11-01/FirewallRules.json",
    "azure locks": AZURE + "resources/resource-manager/Microsoft.Authorization/locks/stable/2016-09-01/locks.json",
    "azure subscriptions": AZURE + "resources/resource-manager/Microsoft.Resources/subscriptions/stable/2022-12-01/subscriptions.json",
}  # fmt: skip


def fetch(url: str):
    request = urllib.request.Request(url, headers={"User-Agent": "oortia format check"})
    for more in (2, 1, 0):  # these files are large, and a download can stop halfway
        try:
            with urllib.request.urlopen(request, timeout=90) as answer:
                text = answer.read()
            break
        except urllib.error.HTTPError as error:
            raise SystemExit(f"{url} answered {error.code}. Has the company moved it?") from None
        except (OSError, http.client.HTTPException):
            if not more:
                raise
    return yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) if url.endswith(".yaml") else json.loads(text)


problems: set[str] = set()


class Shape:
    """One node of a description. `fields()` is None where the company does not describe the fields."""

    def fields(self) -> dict[str, Shape] | None: ...
    def item(self) -> Shape | None: ...
    def words(self) -> list | None: ...


class OpenAPI(Shape):
    def __init__(self, doc, node, load=None):
        self.doc, self.node, self.load = doc, node, load
        while "$ref" in self.node:
            place, _, at = self.node["$ref"].partition("#")
            if place:  # Azure points to other files
                self.load = self.load or (lambda p: {})
                self.doc = self.load(place)
            target = self.doc
            for part in [p for p in at.split("/") if p]:
                target = target.get(part.replace("~1", "/"), {}) if isinstance(target, dict) else {}
            self.node = target

    def _go(self, node):
        return OpenAPI(self.doc, node, self.load)

    def fields(self):
        found, any_ = {}, False
        for part in [*self.node.get("allOf", []), *self.node.get("oneOf", []), *self.node.get("anyOf", [])]:
            inner = self._go(part).fields()
            any_ |= inner is not None
            found |= inner or {}
        if "properties" in self.node:
            any_ = True
            found |= {k: self._go(v) for k, v in self.node["properties"].items()}
        return found if any_ else None

    def item(self):
        node = next((n for n in [self.node, *[self._go(p).node for p in self.node.get("allOf", []) + self.node.get("oneOf", []) + self.node.get("anyOf", [])]] if "items" in n), None)
        return self._go(node["items"]) if node else None

    def words(self):
        if "x-ms-enum" in self.node and self.node["x-ms-enum"].get("modelAsString"):
            return None
        return self.node.get("enum")


class Ovh(Shape):
    def __init__(self, doc, type_):
        self.doc, self.type = doc, type_

    def fields(self):
        model = self.doc["models"].get(self.type)
        return {k: Ovh(self.doc, p.get("fullType") or p["type"]) for k, p in model["properties"].items()} if model and "properties" in model else None

    def item(self):
        return Ovh(self.doc, self.type[:-2]) if self.type.endswith("[]") else None

    def words(self):
        return (self.doc["models"].get(self.type) or {}).get("enum")


class Google(OpenAPI):
    def __init__(self, doc, node, load=None):
        super().__init__(doc, doc["schemas"][node["$ref"]] if "$ref" in node else node)

    def _go(self, node):
        return Google(self.doc, node)

    def fields(self):
        more = self.node.get("additionalProperties")
        if more and "properties" not in self.node:
            shape = self._go(more)
            return type("Any", (dict,), {"get": lambda s, k, d=None: shape, "__contains__": lambda s, k: True, "__getitem__": lambda s, k: shape})()
        return super().fields()


def compare(value, shape: Shape | None, at: str) -> None:
    if shape is None or value is None:
        return
    if isinstance(value, dict) and (fields := shape.fields()) is not None:
        for name, inner in value.items():
            if name not in fields:
                problems.add(f"the pretend answer has a field that does not exist: {at}.{name}")
            else:
                compare(inner, fields[name], f"{at}.{name}")
    elif isinstance(value, list):
        for inner in value:
            compare(inner, shape.item(), at + "[]")
    elif (words := shape.words()) and value not in words:
        problems.add(f"{at} = {value!r} is not one of {words[:12]}")


class Watch(dict):
    """An answer that remembers what OORTIA looked for in it."""

    def __init__(self, value, shape, at):
        super().__init__(value)
        self.shape, self.at = shape, at

    def _seen(self, name, value):
        fields = self.shape.fields() if self.shape else None
        if fields is None:
            return watch(value, None, self.at)
        if name == "extended" and self.at == "microsoft.compute/virtualmachines":
            return value  # only Azure's list has it. Its form is in Azure's sample questions
        if name not in fields:
            problems.add(f"OORTIA reads a field that does not exist: {self.at}.{name}")
            return value
        return watch(value, fields[name], f"{self.at}.{name}")

    def __getitem__(self, name):
        return self._seen(name, super().__getitem__(name))

    def get(self, name, default=None):
        return self._seen(name, super().get(name, default))

    def items(self):
        return [(k, self[k]) for k in self]

    def values(self):
        return [self[k] for k in self]


def watch(value, shape, at):
    if isinstance(value, dict):
        return Watch(value, shape, at)
    if isinstance(value, list):
        return [watch(v, shape.item() if shape else None, at + "[]") for v in value]
    return value


def openapi_answer(doc, method: str, path: str, load=None) -> tuple[str, Shape] | None:
    for template, operations in doc["paths"].items():
        base = doc.get("servers", [{}])[0].get("url", "") if doc.get("servers") else ""
        prefix = re.sub(r"^https?://[^/]+", "", base)
        if re.fullmatch(re.sub(r"\\\{[^}]*\\\}", "[^/]+", re.escape(prefix + template)), path, re.I) and method.lower() in operations:
            answer = OpenAPI(doc, operations[method.lower()]["responses"]["200"], load)
            node = answer.node.get("schema") or next(iter(answer.node["content"].values()))["schema"]
            return f"{method} {template}", OpenAPI(answer.doc, node, load)
    return None


def main() -> int:
    """`python tests/official.py test` plants mistakes first, to prove that this script finds them."""
    with ThreadPoolExecutor(12) as pool:
        docs = dict(zip(SPECS, pool.map(fetch, SPECS.values()), strict=True))
    cache: dict[str, object] = {}

    def loader(home: str):
        def load(place: str):
            url = urllib.parse.urljoin(home, place)
            if url not in cache:
                cache[url] = fetch(url)
            return cache[url]

        return load

    def find(kind: str, key: str) -> tuple[str, Shape | None] | None:
        method, url = key.split(" ", 1)
        path = re.sub(r"^https://[^/]+", "", url)
        if kind in ("hetzner", "digitalocean", "hostinger"):
            return openapi_answer(docs[kind], method, path)
        if kind == "ovh":
            for name in ("cloud", "vps", "domain", "ip", "auth", "dedicated/server"):
                for api in docs[f"ovh {name}"]["apis"]:
                    pattern = "/".join("[^/]+(/32)?" if p == "{ip}" else "[^/]+" if p.startswith("{") else re.escape(p) for p in api["path"].split("/"))
                    if re.fullmatch("/1.0" + pattern, path):
                        for op in api["operations"]:
                            if op["httpMethod"] == method:
                                return f"{method} {api['path']}", Ovh(docs[f"ovh {name}"], op["responseType"])
        if kind == "google":
            doc = docs["google " + url.split("//")[1].split(".")[0]]

            def methods(resources):
                for r in resources.values():
                    yield from r.get("methods", {}).values()
                    yield from methods(r.get("resources", {}))

            for m in methods(doc["resources"]):
                template = "/" + doc.get("servicePath", "") + (m.get("flatPath") or m["path"])
                if m["httpMethod"] == method and re.fullmatch(re.sub(r"\\\{[^}]*\\\}", "[^/]+", re.escape(template)), path):
                    return f"{method} {template}", Google(doc, m["response"])
        if kind == "azure":
            for name in ("graph", "blob", "postgres rules", "mysql rules", "sql rules", "locks", "subscriptions"):
                if found := openapi_answer(docs[f"azure {name}"], method, path, loader(SPECS[f"azure {name}"])):
                    return found
        return None

    # The rows of Azure's list have the same `properties` as the things themselves.
    rows = {
        "microsoft.compute/virtualmachines": ("compute", "VirtualMachineProperties"), "microsoft.compute/disks": ("disk", "DiskProperties"),
        "microsoft.network/networkinterfaces": ("networkInterface", "NetworkInterfacePropertiesFormat"), "microsoft.network/networksecuritygroups": ("networkSecurityGroup", "NetworkSecurityGroupPropertiesFormat"),
        "microsoft.network/publicipaddresses": ("publicIpAddress", "PublicIPAddressPropertiesFormat"), "microsoft.network/virtualnetworks": ("virtualNetwork", "VirtualNetworkPropertiesFormat"),
        "microsoft.storage/storageaccounts": ("storage", "StorageAccountProperties"), "microsoft.dbforpostgresql/flexibleservers": ("postgres", "ServerProperties"),
    }  # fmt: skip

    import oortia.cloud.door as door

    if sys.argv[1:] == ["test"]:
        real = dict(WORLDS)
        WORLDS["hetzner"] = lambda bad: {k: {**v, "wrong_field": 1} for k, v in real["hetzner"](bad).items()}
        docs["ovh vps"]["models"]["vps.VPS"]["properties"].pop("zone")
        docs["digitalocean"]["components"]["schemas"]["droplet"]["properties"].pop("features")
        docs["google compute"]["schemas"]["Firewall"]["properties"].pop("sourceRanges")
        docs["azure compute"]["definitions"]["VirtualMachineProperties"]["properties"].pop("networkProfile")
        docs["ovh domain"]["models"]["domain.RenewalStateEnum"]["enum"].remove("manual_renew")
    looked = 0
    for kind in WORLDS:
        for bad in (False, True):
            adapter, web = cloud(kind, bad)
            for key, answer in web.routes.items():
                found = find(kind, key)
                if not found:
                    problems.add(f"no official description of {key}")
                elif not callable(answer) and not isinstance(answer, Refuse):
                    looked += 1
                    compare(answer, found[1], found[0])

            original = door.Door._send

            def send(self, method, path, query, body, kind=kind, original=original):
                answer = original(self, method, path, query, body)
                at, shape = find(kind, f"{method} {self.home}{urllib.parse.unquote(path)}") or ("?", None)
                if kind == "azure" and method == "POST":
                    for row in answer["data"]:
                        if row.get("type") in rows:
                            name, definition = rows[row["type"]]
                            doc = docs[f"azure {name}"]
                            real = OpenAPI(doc, {"$ref": f"#/definitions/{definition}"}, loader(SPECS[f"azure {name}"]))
                            if real.fields() is None:
                                problems.add(f"no official description of {definition}")
                            plain = {k: v for k, v in row["properties"].items() if k != "extended"}  # only Azure's list has `extended`
                            compare(plain, real, row["type"])
                            extended = row["properties"].get("extended")
                            row["properties"] = Watch(plain, real, row["type"])
                            if extended:
                                dict.__setitem__(row["properties"], "extended", extended)
                    return answer
                return watch(answer, shape, at)

            door.Door._send = send
            try:
                from oortia.cloud.checks import scan

                scan(adapter, adapter.who())
            finally:
                door.Door._send = original
    for problem in sorted(problems):
        print("-", problem)
    print(f"Compared {looked} pretend answers and every field OORTIA reads: {len(problems)} differences")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
