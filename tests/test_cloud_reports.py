"""Every mistake that an independent tester found in the cloud checks on their first day, kept as a test.

Each test changes one thing in the healthy pretend account of pretend.py and says what OORTIA must answer.
"""

from __future__ import annotations

import copy
import re

import pytest
from pretend import SUB, WORLDS, Refuse, cloud

from oortia.cloud.checks import scan
from oortia.cloud.facts import applies_to, system_from

HOMES = {
    "hetzner": "https://api.hetzner.cloud/v1/", "digitalocean": "https://api.digitalocean.com/v2/", "hostinger": "https://developers.hostinger.com/api/", "ovh": "https://api.eu.ovhcloud.com/1.0/",
    "google": "https://compute.googleapis.com/compute/v1/projects/shop-prod-1/", "azure": "https://management.azure.com/",
}  # fmt: skip
WIDE = ["0.0.0.0/0", "::/0"]


class World:
    """A healthy account. `world[path]` is the answer at that address, ready to be changed."""

    def __init__(self, kind: str) -> None:
        self.kind, self.routes = kind, {k: v if callable(v) or isinstance(v, Refuse) else copy.deepcopy(v) for k, v in WORLDS[kind](False).items()}

    def _key(self, path: str) -> str:
        return "GET " + (path if path.startswith("https:") else HOMES[self.kind] + path)

    def __getitem__(self, path):
        return self.routes[self._key(path)]

    def __setitem__(self, path, answer):
        self.routes[self._key(path)] = answer

    def check(self):
        adapter, _ = cloud(self.kind, self.routes)
        outcome = scan(adapter, adapter.who())
        assert not [g for g in outcome.not_checked if "internal error" in g.reason], outcome.not_checked
        return {f.check: f for f in outcome.findings}, " | ".join(f"{g.what}: {g.reason}" for g in outcome.not_checked)


def rows(world: World) -> list[dict]:
    """Azure gives one long list, made by a function. This turns it into a list that can be changed."""
    key = "POST https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
    adapter, _ = cloud("azure", world.routes)
    from oortia.cloud import azure

    everything, kept = adapter.ask(azure.EVERYTHING), adapter.ask(azure.BACKUPS)
    world.kept = kept
    world.routes[key] = lambda query, body: {"data": kept if body["query"].startswith("recovery") else everything, "resultTruncated": "false"}
    return everything


def row(all_rows: list[dict], type: str) -> dict:
    return next(r for r in all_rows if r["type"] == f"microsoft.{type}")


# 1 and 12: Hostinger


@pytest.mark.parametrize(("protocol", "port", "name"), [("PostgreSQL", "5432", "PostgreSQL"), ("MySQL", "3306", "MySQL")])
def test_hostinger_databases_open_by_name(protocol, port, name):
    world = World("hostinger")
    world["vps/v1/firewall"]["data"][0]["rules"].append({"id": 9, "action": "accept", "protocol": protocol, "port": port, "source": "any", "source_detail": "any"})
    found, _ = world.check()
    assert list(found) == ["cloud.open-port"] and found["cloud.open-port"].severity == "critical" and name in found["cloud.open-port"].title


def test_hostinger_certificate_that_waits():
    world = World("hostinger")
    world["hosting/v1/accounts/u1/websites/shop.example/ssl/status"] |= {"status": "waiting_for_retry", "expires_at": None, "last_error": "the domain points elsewhere"}
    found, _ = world.check()
    assert "the domain points elsewhere" in " ".join(found["cloud.certificate-ending"].evidence)


def test_hostinger_domain_that_waits_for_its_owner():
    world = World("hostinger")
    world["domains/v1/portfolio"][0]["status"] = "pending_verification"
    assert "confirm who you are" in " ".join(world.check()[0]["cloud.trouble"].evidence)


def test_hostinger_without_a_scanner():
    world = World("hostinger")
    world["vps/v1/virtual-machines/21/monarx"] = Refuse(422, {"message": "Monarx is not installed"})
    found, gaps = world.check()
    assert not found and "Harmful files on srv21.hstgr.cloud: Hostinger's malware scanner is not installed there" in gaps


@pytest.mark.parametrize("state", ["recovery", "restoring", "recreating", "unsuspending", "stopping_recovery"])
def test_hostinger_busy_is_not_off(state):
    world = World("hostinger")
    world["vps/v1/virtual-machines"][0]["state"] = state
    assert world.check()[0] == {}


# 2, 3, 9, 11, 16, 17, 19 and 21: OVH

VPS = "vps/vps-1.vps.ovh.net"
PROJECT = f"cloud/project/{'a' * 32}"
DB = f"{PROJECT}/database/service/10000000-0000-0000-0000-000000000001"


def test_ovh_second_address_without_firewall():
    world = World("ovh")
    world[f"{VPS}/ips"].append("198.51.100.77")
    world["ip/198.51.100.77/32/firewall"] = []
    found, _ = world.check()
    assert list(found) == ["cloud.no-firewall"] and "198.51.100.77" in found["cloud.no-firewall"].evidence[0]


def test_ovh_second_address_that_nobody_can_look_up():
    world = World("ovh")
    world[f"{VPS}/ips"].append("198.51.100.77")
    found, gaps = world.check()
    assert not found and "Firewall rules of servers: vps-1" in gaps


def test_ovh_says_that_ipv6_is_not_protected():
    assert "IPv6 addresses of rented servers" in World("ovh").check()[1]


def test_ovh_block_of_addresses_on_a_dedicated_server():
    world = World("ovh")
    bad = WORLDS["ovh"](True)
    world["dedicated/server"].append("ns1.ip-198-51-100.eu")
    for part in ("", "/serviceInfos"):
        world[f"dedicated/server/ns1.ip-198-51-100.eu{part}"] = bad[f"GET https://api.eu.ovhcloud.com/1.0/dedicated/server/ns1.ip-198-51-100.eu{part}"]
    world["dedicated/server/ns1.ip-198-51-100.eu"] |= {"ip": "198.51.100.1", "state": "ok"}
    world["dedicated/server/ns1.ip-198-51-100.eu/ips"] = ["198.51.100.1/32", "203.0.113.8/30"]
    world["ip/203.0.113.8/30/firewall"] = ["203.0.113.8"]
    world["ip/203.0.113.8/30/firewall/203.0.113.8"] = {"ipOnFirewall": "203.0.113.8", "enabled": True, "state": "ok"}
    world["ip/203.0.113.8/30/firewall/203.0.113.8/rule"] = []
    assert "203.0.113.9" in world.check()[0]["cloud.no-firewall"].evidence[0]


def test_ovh_suspended_project():
    world = World("ovh")
    world[f"cloud/project/{'b' * 32}"]["status"] = "suspended"
    assert "the project closed" in world.check()[0]["cloud.trouble"].title


@pytest.mark.parametrize("change", [{"suspensionState": "suspended"}, {"state": "registry_suspended"}, {"state": "technical_suspended"}, {"state": "restorable"}, {"state": "dispute"}])
def test_ovh_domain_in_trouble(change):
    world = World("ovh")
    world["domain/shop.example"] |= change
    assert list(world.check()[0]) == ["cloud.trouble"]


def test_ovh_storage_used_as_a_website():
    world = World("ovh")
    world[f"{PROJECT}/storage"].append({"id": "s9", "name": "my-site", "region": "GRA", "containerType": "static"})
    found, gaps = world.check()
    assert not found and "File storage used as a website: my-site" in gaps


def test_ovh_private_database():
    world = World("ovh")
    world[DB] |= {"networkType": "private", "ipRestrictions": [{"ip": "0.0.0.0/0", "description": "", "status": "READY"}]}
    assert world.check()[0] == {}
    world[DB]["networkType"] = "public"
    assert list(world.check()[0]) == ["cloud.open-database"]


def test_ovh_database_that_has_no_backups_to_switch_on():
    world = World("ovh")
    world[DB] |= {"engine": "kafka", "version": "3.8", "backups": None}
    found, gaps = world.check()
    assert not found and "Backups of databases: orders" in gaps


@pytest.mark.parametrize(("type", "found"), [("automaticForcedProduct", []), ("automaticV2016", []), ("oneShot", ["cloud.ending"]), ("manual", ["cloud.ending"])])
def test_ovh_renewal_that_is_not_described(type, found):
    world = World("ovh")
    world[f"{VPS}/serviceInfos"] |= {"renew": None, "renewalType": type, "expiration": "2027-01-10"}
    answer = world.check()[0]
    assert list(answer) == found
    if type == "oneShot":
        assert answer["cloud.ending"].certainty == "likely" and "will not renew" not in answer["cloud.ending"].title


# 4, 10, 18 and 22: Azure


@pytest.mark.parametrize("state", ["ProtectionError", "ProtectionPaused", "Invalid", "BackupsSuspended", "ProtectionStopped"])
def test_azure_backup_that_does_not_work(state):
    world = World("azure")
    rows(world)
    world.kept[0]["state"] = state
    found, _ = world.check()
    assert list(found) == ["cloud.no-backup"] and state in found["cloud.no-backup"].evidence[0]


def test_azure_two_vaults_and_one_works():
    world = World("azure")
    rows(world)
    world.kept.append(world.kept[0] | {"state": "ProtectionStopped"})
    assert world.check()[0] == {}


@pytest.mark.parametrize("state", ["PastDue", "Disabled", "Warned"])
def test_azure_account_in_trouble(state):
    world = World("azure")
    world[f"subscriptions/{SUB}"]["state"] = state
    assert "the subscription Shop" in world.check()[0]["cloud.trouble"].title


def test_azure_rule_about_other_servers():
    world = World("azure")
    every = rows(world)
    group = {"id": f"/subscriptions/{SUB}/resourceGroups/Shop/providers/Microsoft.Network/applicationSecurityGroups/db"}
    rule = {"priority": 300, "access": "Allow", "direction": "Inbound", "protocol": "Tcp", "sourceAddressPrefix": "*", "destinationPortRange": "5432", "destinationApplicationSecurityGroups": [group]}
    row(every, "network/networksecuritygroups")["properties"]["securityRules"].append({"name": "db", "properties": rule})
    assert world.check()[0] == {}
    row(every, "network/networkinterfaces")["properties"]["ipConfigurations"][0]["properties"]["applicationSecurityGroups"] = [{"id": group["id"].upper()}]
    assert list(world.check()[0]) == ["cloud.open-port"]
    del rule["destinationApplicationSecurityGroups"]
    rule["destinationAddressPrefix"] = "10.0.9.9"
    assert world.check()[0] == {}
    rule["destinationAddressPrefix"] = "10.0.1.0/24"
    assert list(world.check()[0]) == ["cloud.open-port"]


def test_azure_copy_of_a_database_has_a_partner():
    world = World("azure")
    db = row(rows(world), "dbforpostgresql/flexibleservers")["properties"]
    db["highAvailability"] = {"mode": "Disabled"}
    assert list(world.check()[0]) == ["cloud.one-copy"]
    db["replicationRole"] = "AsyncReplica"
    assert world.check()[0] == {}


@pytest.mark.parametrize("type", ["network/networkinterfaces", "network/publicipaddresses", "network/networksecuritygroups", "network/virtualnetworks"])
def test_azure_parts_that_this_login_may_not_see(type):
    """Azure leaves things out of its list without a word when the login may not read them."""
    world = World("azure")
    every = rows(world)
    every[:] = [r for r in every if r["type"] != f"microsoft.{type}"]
    found, gaps = world.check()
    assert not found and "Firewall rules of servers: web-1" in gaps


def test_azure_server_without_a_known_power_state():
    world = World("azure")
    del row(rows(world), "compute/virtualmachines")["properties"]["extended"]
    found, gaps = world.check()
    assert not found and "Whether servers are switched on: web-1" in gaps


# 5, 10, 15, 18 and 22: Google


def rule(name: str, network: str, port: str, **changes):
    entry = {("denied" if changes.pop("deny", False) else "allowed"): [{"IPProtocol": "tcp", "ports": [port]}]}
    return {"name": name, "direction": "INGRESS", "network": f"https://www.googleapis.com/compute/v1/projects/shop-prod-1/global/networks/{network}", "priority": 1000, "sourceRanges": ["0.0.0.0/0"]} | entry | changes


def vm(world: World) -> dict:
    return world["aggregated/instances"]["items"]["zones/europe-west1-b"]["instances"][0]


def test_google_judges_each_network_card_by_its_own_rules():
    world = World("google")
    vm(world)["networkInterfaces"].append({"network": rule("x", "inside", "1")["network"], "networkIP": "10.9.0.2"})
    world["global/firewalls"]["items"].append(rule("inside-open", "inside", "5432"))
    assert world.check()[0] == {}  # that card has no internet address
    world["global/firewalls"]["items"] += [rule("db", "default", "5432"), rule("inside-shut", "inside", "0-65535", deny=True, priority=10)]
    found, _ = world.check()
    assert list(found) == ["cloud.open-port"] and "db lets" in found["cloud.open-port"].evidence[0]


def test_google_rule_about_another_address():
    world = World("google")
    world["global/firewalls"]["items"].append(rule("db", "default", "5432", destinationRanges=["10.1.2.3/32"]))
    assert "cloud.open-port" not in world.check()[0]
    world["global/firewalls"]["items"][-1]["destinationRanges"] = ["10.132.0.0/20"]
    assert "cloud.open-port" in world.check()[0]


def test_google_network_of_another_project():
    world = World("google")
    vm(world)["networkInterfaces"][0]["network"] = "https://www.googleapis.com/compute/v1/projects/host-project/global/networks/default"
    found, gaps = world.check()
    assert not found and "Firewall rules of servers: web-1" in gaps


def test_google_plan_that_makes_no_copies():
    world = World("google")
    plan = world["aggregated/resourcePolicies"]["items"]["regions/europe-west1"]["resourcePolicies"][0]
    del plan["snapshotSchedulePolicy"]
    plan["diskConsistencyGroupPolicy"] = {}
    assert list(world.check()[0]) == ["cloud.no-backup"]


def test_google_disk_that_is_not_in_the_list():
    world = World("google")
    world["aggregated/disks"] = {}
    found, gaps = world.check()
    assert not found and "Backups of servers: web-1" in gaps and "Which system runs on servers: web-1" in gaps


def test_google_certificate_that_cannot_be_made():
    world = World("google")
    cert = world["aggregated/sslCertificates"]["items"]["zones/europe-west1-b"]["sslCertificates"][0]
    cert["managed"] = {"status": "PROVISIONING", "domains": ["shop.example"], "domainStatus": {"shop.example": "FAILED_NOT_VISIBLE"}}
    del cert["expireTime"]
    assert "shop.example: FAILED_NOT_VISIBLE" in " ".join(world.check()[0]["cloud.certificate-ending"].evidence)


@pytest.mark.parametrize(("role", "said"), [("roles/storage.objectCreator", "can put files"), ("roles/storage.legacyBucketReader", "can list the files"), ("roles/storage.objectAdmin", "can read files")])
def test_google_says_what_everyone_can_do(role, said):
    world = World("google")
    world["https://storage.googleapis.com/storage/v1/b/shop-private/iam"]["bindings"].append({"role": role, "members": ["allUsers"]})
    assert said in world.check()[0]["cloud.public-files"].title


def test_google_key_with_an_end():
    world = World("google")
    key = world["https://iam.googleapis.com/v1/projects/shop-prod-1/serviceAccounts/web@shop-prod-1.iam.gserviceaccount.com/keys"]["keys"][0]
    key |= {"validAfterTime": "2026-01-01T00:00:00Z", "validBeforeTime": "2027-01-28T00:00:00Z"}
    assert world.check()[0]["google.old-key"].title.endswith("days old and works until 2027-01-28")


def test_google_without_a_way_to_pay():
    world = World("google")
    world["https://cloudbilling.googleapis.com/v1/projects/shop-prod-1/billingInfo"] = {"name": "x", "projectId": "shop-prod-1"}
    assert "no working way to pay" in world.check()[0]["cloud.trouble"].evidence[0]


# 10: DigitalOcean


def test_digitalocean_account_in_trouble():
    world = World("digitalocean")
    world["account"]["account"] |= {"status": "locked", "status_message": "Please pay your bill"}
    assert "Please pay your bill" in world.check()[0]["cloud.trouble"].evidence[0]


def test_digitalocean_retired_system_is_still_known():
    world = World("digitalocean")
    world["droplets"]["droplets"][0]["image"] |= {"public": False, "status": "retired", "name": "18.04 (LTS) x64"}
    assert list(world.check()[0]) == ["cloud.old-system"]


# 6, 7, 8, 13, 14, 20 and 22: every company


@pytest.mark.parametrize("kind", sorted(WORLDS))
def test_what_is_never_read_is_said(kind):
    gaps = World(kind).check()[1]
    assert "Firewall rules for UDP" in gaps
    assert "oad balancers" in gaps or kind == "hostinger"
    assert "Firewall policies" in gaps or kind != "google"
    assert "SQL Managed Instance" in gaps or kind != "azure"


@pytest.mark.parametrize(("kind", "what"), [
    ("digitalocean", "Whether databases demand encrypted connections: orders"), ("azure", "Whether databases demand encrypted connections: orders"), ("ovh", "Whether databases demand encrypted connections: orders"),
    ("digitalocean", "Delete protection of servers: web-1"), ("hostinger", "Delete protection of servers: srv21.hstgr.cloud"), ("ovh", "Delete protection of servers: vps-1"),
])  # fmt: skip
def test_what_the_company_does_not_say_is_said(kind, what):
    assert what in World(kind).check()[1]


def test_systems_and_versions_that_nobody_knows():
    world = World("digitalocean")
    world["droplets"]["droplets"][0]["image"] |= {"type": "snapshot", "public": False, "name": "before the move"}
    assert "Which system runs on servers: web-1" in world.check()[1]
    world["droplets"]["droplets"][0]["image"] |= {"type": "base", "distribution": "Debian", "name": "99 x64"}
    assert "How long Debian 99 on web-1 still gets fixes" in world.check()[1]
    world = World("ovh")
    world[DB] |= {"engine": "mongodb", "version": "4.4"}
    assert "How long databases still get fixes: orders" in world.check()[1]


@pytest.mark.parametrize(("kind", "path"), [("hetzner", "firewalls"), ("digitalocean", "firewalls")])
def test_every_port_and_a_database_by_name_is_the_worst(kind, path):
    world = World(kind)
    rules = world[path]["firewalls"][0]["rules" if kind == "hetzner" else "inbound_rules"]

    def add(port):
        rules.append({"direction": "in", "protocol": "tcp", "port": port, "source_ips": WIDE} if kind == "hetzner" else {"protocol": "tcp", "ports": port or "0", "sources": {"addresses": WIDE}})

    add("3306")
    assert world.check()[0]["cloud.open-port"].severity == "critical"
    add(None)
    found = world.check()[0]["cloud.open-port"]
    assert found.severity == "critical" and found.title.startswith("Every port")
    del rules[-2]
    assert world.check()[0]["cloud.open-port"].severity == "high"


def test_hostinger_server_that_is_not_set_up_yet():
    world = World("hostinger")
    world["vps/v1/virtual-machines"][0] |= {"state": "initial", "hostname": None, "ipv4": None, "ipv6": None, "template": None}
    found, gaps = world.check()
    assert not found and "Which system runs on servers: server 21" in gaps and "a form that" not in gaps


def test_a_suspended_server_is_not_called_switched_off():
    world = World("hostinger")
    world["vps/v1/virtual-machines"][0]["state"] = "suspended"
    assert list(world.check()[0]) == ["cloud.trouble"]


def test_azure_address_without_a_number_is_free():
    world = World("azure")
    every = rows(world)
    every.append(row(every, "network/publicipaddresses") | {"id": "/x/spare", "name": "spare", "properties": {"publicIPAllocationMethod": "Dynamic"}})
    assert world.check()[0] == {}
    every[-1]["properties"]["ipAddress"] = "203.0.113.98"
    assert list(world.check()[0]) == ["cloud.unused-address"]


@pytest.mark.parametrize(("engine", "found"), [("valkey", []), ("postgresql", ["cloud.database-no-backup"])])
def test_ovh_a_cache_is_not_a_lost_database(engine, found):
    world = World("ovh")
    world[DB] |= {"engine": engine, "version": "17", "backups": {"regions": [], "time": "03:00:00"}}
    assert list(world.check()[0]) == found


def test_google_rule_without_any_source_is_for_everyone():
    world = World("google")
    world["global/firewalls"]["items"].append(rule("db", "default", "5432"))
    del world["global/firewalls"]["items"][-1]["sourceRanges"]
    assert "cloud.open-port" in world.check()[0]
    world["global/firewalls"]["items"][-1]["sourceTags"] = ["web"]
    assert world.check()[0] == {}


@pytest.mark.parametrize("kind", ["digitalocean", "ovh", "google", "google group", "hetzner"])
def test_nodes_that_the_company_replaces_need_no_backup(kind):
    world = World(kind.split()[0])
    if kind == "digitalocean":
        world["droplets"]["droplets"][0] |= {"tags": ["web", "k8s", "k8s:worker"], "features": []}
    elif kind == "hetzner":
        world["servers"]["servers"][0] |= {"labels": {"hcloud/node-group": "pool-1"}, "backup_window": None, "protection": {"delete": False, "rebuild": False}}
    elif kind == "ovh":
        world[f"{PROJECT}/instance"].append(world[f"{PROJECT}/instance"][0] | {"id": "n", "name": "nodepool-1a2b-node-3c4d5e"})
    else:
        world["aggregated/disks"]["items"]["zones/europe-west1-b"]["disks"][0]["resourcePolicies"] = []
        vm(world)["deletionProtection"] = False
        assert set(world.check()[0]) == {"cloud.no-backup", "cloud.easy-to-delete"}
        group = {"items": [{"key": "created-by", "value": "projects/1/zones/z/instanceGroupManagers/web"}]}
        vm(world).update({"labels": {"goog-gke-node": ""}} if kind == "google" else {"metadata": group})
    assert world.check()[0] == {}


@pytest.mark.parametrize(("text", "system"), [
    ("ubuntu-pro-2004-focal-v20260101", "ubuntu-pro 20.04"), ("0001-com-ubuntu-pro-focal pro-20_04-lts-gen2", "ubuntu-pro 20.04"), ("ubuntu-2004-focal-v2026", "ubuntu 20.04"),
    ("ubuntu-os-provisioned-2204", "ubuntu 22.04"), ("ubuntu-24_04-lts ubuntu-pro", "ubuntu 24.04"),
])  # fmt: skip
def test_ubuntu_pro_gets_fixes_for_longer(text, system):
    assert system_from(text) == system


def test_whom_a_rule_is_about():
    assert applies_to(["10.0.0.0/8"], "10.1.2.3") and applies_to(["VirtualNetwork"], "10.1.2.3") and applies_to(["*"], "10.1.2.3")
    assert not applies_to(["10.2.0.0/16", "Internet"], "10.1.2.3") and not applies_to(["2001:db8::/32"], "10.1.2.3") and not applies_to([], "10.1.2.3")


# A field that a company promises and does not send


@pytest.mark.parametrize(("kind", "path", "field"), [
    ("hetzner", "servers", "backup_window"), ("hetzner", "volumes", "server"), ("digitalocean", "droplets", "features"), ("digitalocean", "volumes", "droplet_ids"), ("digitalocean", "firewalls", "firewalls"),
    ("hostinger", "vps/v1/virtual-machines", "firewall_group_id"), ("hostinger", "hosting/v1/websites", "is_enabled"), ("ovh", DB, "ipRestrictions"), ("ovh", f"{PROJECT}/volume", "attachedTo"),
])  # fmt: skip
def test_a_missing_field_is_neither_a_problem_nor_healthy(kind, path, field):
    world = World(kind)

    def remove(value):
        if isinstance(value, dict):
            return {k: remove(v) for k, v in value.items() if k != field}
        return [remove(v) for v in value] if isinstance(value, list) else value

    world[path] = remove(world[path])
    found, gaps = world.check()
    assert not found and re.search(rf"a form that OORTIA does not know \(KeyError: '{field}'\)", gaps)


def test_a_database_whose_list_of_visitors_is_missing():
    world = World("digitalocean")
    world["databases/9cc10173-e9ea-4176-9dbc-a4cee4c4ff30/firewall"] = {}
    found, gaps = world.check()
    assert not found and "Who may connect to databases: orders" in gaps


# The first real account: an app that could take more rights, and passwords inside addresses

RUN = "https://run.googleapis.com/apis/serving.knative.dev/v1/namespaces/shop-prod-1/services"
RIGHTS = "POST https://cloudresourcemanager.googleapis.com/v1/projects/shop-prod-1:getIamPolicy"
USUAL = "1234-compute@developer.gserviceaccount.com"


def _app(*roles: str, robot: str = USUAL, **more) -> World:
    """The healthy shop runs as the usual account, and that account has these roles."""
    world = World("google")
    spec = world[RUN]["items"][0]["spec"]["template"]["spec"]
    spec.pop("serviceAccountName")  # Google then takes the usual account
    world.routes[RIGHTS]["bindings"] += [{"role": f"roles/{role}", "members": [f"serviceAccount:{robot}"]} | more for role in roles]
    return world


@pytest.mark.parametrize(("roles", "says"), [
    (("run.admin", "iam.serviceAccountUser"), "start and replace programs"), (("cloudbuild.builds.editor", "iam.serviceAccountUser"), "start and replace programs"),
    (("resourcemanager.projectIamAdmin",), "give itself every role"), (("iam.serviceAccountTokenCreator",), "act as every other"), (("iam.serviceAccountKeyAdmin",), "make keys for"),
])  # fmt: skip
def test_an_app_that_can_take_more_rights(roles, says):
    found = _app(*roles).check()[0]["google.strong-app"]
    text = " ".join(found.evidence)
    assert found.resource == USUAL and "shop runs as" in text and says in text and "read every secret" in text


@pytest.mark.parametrize("world", [
    _app("run.admin"), _app("iam.serviceAccountUser"), _app("iam.serviceAccountUser", "logging.logWriter", "run.invoker"),
    _app("run.admin", "iam.serviceAccountUser", robot="build@shop-prod-1.iam.gserviceaccount.com"), _app("iam.serviceAccountTokenCreator", condition={"title": "x", "expression": "false"}),
])  # fmt: skip
def test_an_app_with_ordinary_rights(world):
    assert "google.strong-app" not in world.check()[0]


def test_an_app_with_full_control_is_reported_once():
    found = _app("editor", "run.admin", "iam.serviceAccountUser").check()[0]
    assert "google.strong-robot" in found and "google.strong-app" not in found


def test_a_password_inside_an_address():
    world = World("google")
    world[RUN]["items"][0]["spec"]["template"]["spec"]["containers"][0]["env"] += [{"name": "REDIS_URL", "value": "redis://default:hunter2hunter2@cache.example:6379"}, {"name": "ENCRYPTION_KEY", "value": "k" * 44}]
    found = world.check()[0]["google.secret-in-settings"]
    assert found.title == "shop keeps 2 secrets in plain settings" and found.severity == "high" and "hunter2" not in str(found) and "kkkk" not in str(found)
    assert "cannot be opened" in found.fix


def test_a_place_that_google_could_not_reach_is_named():
    world = World("google")
    world[RUN]["unreachable"] = ["europe-west15"]
    assert "Cloud Run in europe-west15" in world.check()[1]
