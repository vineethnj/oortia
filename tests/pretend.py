"""Pretend copies of six cloud companies, one with planted problems and one healthy.

The answers have the shape that each company describes in its own public documentation.
tests/official.py compares them with those documents. Nothing here comes from a real account.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.parse
from datetime import UTC, datetime
from email.message import Message

NOW = datetime(2026, 12, 30, 12, tzinfo=UTC)
SUB = "11111111-2222-3333-4444-555555555555"
KEY = "pretend-key-that-must-never-be-shown"


class Refuse:
    def __init__(self, status: int, body: object = None, **headers: str) -> None:
        self.status, self.body, self.headers = status, body or {}, headers


class Pretend:
    """Takes the place of the internet. An address that is not in the copy answers 404."""

    def __init__(self, routes: dict[str, object]) -> None:
        self.routes, self.asked, self.sent = routes, [], []

    def __call__(self, request, timeout=None):
        url = urllib.parse.urlsplit(request.full_url)
        key = f"{request.get_method()} {url.scheme}://{url.netloc}{urllib.parse.unquote(url.path)}"
        self.asked.append(key)
        self.sent.append(request)
        answer = self.routes.get(key, Refuse(404, {"message": "not there"}))
        if callable(answer):
            answer = answer(dict(urllib.parse.parse_qsl(url.query)), json.loads(request.data) if request.data else None)
        if isinstance(answer, Refuse):
            headers = Message()
            for name, value in answer.headers.items():
                headers[name.replace("_", "-")] = value
            raise urllib.error.HTTPError(request.full_url, answer.status, "no", headers, io.BytesIO(json.dumps(answer.body).encode()))
        return io.BytesIO(json.dumps(answer).encode())


def _at(home: str, answers: dict[str, object]) -> dict[str, object]:
    return {(k if k.startswith("POST ") else f"GET {k}").replace(" /", f" {home}/", 1): v for k, v in answers.items()}


# Hetzner


def hetzner(bad: bool) -> dict[str, object]:
    place = {"id": 1, "name": "fsn1", "description": "Falkenstein DC Park 1", "country": "DE", "city": "Falkenstein", "latitude": 50.4, "longitude": 12.3, "network_zone": "eu-central"}
    pages = {"pagination": {"page": 1, "per_page": 50, "previous_page": None, "next_page": None, "last_page": 1, "total_entries": 2}}

    def server(id: int, name: str, **changes):
        return {
            "id": id, "name": name, "status": "running", "created": "2025-01-30T23:55:00Z", "location": place, "locked": False,
            "public_net": {"ipv4": {"id": id, "ip": f"198.51.100.{id}", "blocked": False, "dns_ptr": "a.example.com"},
                           "ipv6": {"id": id, "ip": "2001:db8::/64", "blocked": False, "dns_ptr": []}, "floating_ips": [], "firewalls": [{"id": 38, "status": "applied"}]},
            "private_net": [], "backup_window": "22-02", "protection": {"delete": True, "rebuild": True}, "labels": {}, "volumes": [],
            "server_type": {"id": 1, "name": "cpx22", "cores": 2, "memory": 4, "disk": 80, "prices": [
                {"location": "fsn1", "price_hourly": {"net": "0.0120", "gross": "0.0142"}, "price_monthly": {"net": "7.4900", "gross": "8.9131"}}]},
            "image": {"id": 9, "type": "system", "status": "available", "name": "ubuntu-24.04", "description": "Ubuntu 24.04", "os_flavor": "ubuntu", "os_version": "24.04"},
        } | changes  # fmt: skip

    def rule(port, sources, protocol="tcp", direction="in"):
        return {"description": None, "direction": direction, "source_ips": sources, "destination_ips": [], "protocol": protocol, "port": port}

    wide, home = ["0.0.0.0/0", "::/0"], ["203.0.113.7/32"]
    rules = [rule("80", wide), rule("443", wide), rule("22", home), rule(None, wide, "icmp"), rule("1-65535", ["10.0.0.0/8"]), rule("6379", wide, "tcp", "out")]
    servers = [server(42, "web-1")]
    if bad:
        rules += [rule("3306", wide), rule("22", wide)]
        old = {"id": 8, "type": "snapshot", "status": "available", "name": None, "description": "my copy", "os_flavor": "debian", "os_version": "10"}
        bare = server(43, "old-box")["public_net"] | {"firewalls": []}
        servers += [
            server(43, "old-box", backup_window=None, image=old, public_net=bare, protection={"delete": False, "rebuild": False}),
            server(44, "forgotten", status="off"),
        ]
    disk = {"id": 5, "created": "2025-01-30T23:55:00Z", "name": "data", "server": 42, "location": place, "size": 42, "linux_device": "/dev/x", "protection": {"delete": False},
            "labels": {}, "status": "available", "format": "xfs"}  # fmt: skip
    address = {"id": 7, "name": "a", "labels": {}, "created": "2025-01-30T23:55:00Z", "blocked": False, "location": place, "ip": "198.51.100.42", "dns_ptr": [],
               "protection": {"delete": False}, "type": "ipv4", "auto_delete": True, "assignee_type": "server", "assignee_id": 42}  # fmt: skip
    cert = {"id": 3, "name": "web", "labels": {}, "type": "managed", "certificate": "", "created": "2026-11-01T00:00:00Z", "not_valid_before": "2026-11-01T00:00:00Z",
            "not_valid_after": "2027-03-01T00:00:00Z", "domain_names": ["shop.example"], "fingerprint": "03:c7", "status": {"issuance": "completed", "renewal": "scheduled", "error": None}, "used_by": []}  # fmt: skip
    failed = {"issuance": "completed", "renewal": "failed", "error": {"code": "dns", "message": "The domain points elsewhere"}}
    return _at("https://api.hetzner.cloud", {
        "/v1/servers": {"servers": servers, "meta": pages},
        "/v1/firewalls": {"firewalls": [{"id": 38, "name": "web", "labels": {}, "created": "2025-01-30T23:55:00Z", "rules": rules, "applied_to": []}], "meta": pages},
        "/v1/volumes": {"volumes": [disk] + ([disk | {"id": 6, "name": "left-over", "server": None}] if bad else []), "meta": pages},
        "/v1/primary_ips": {"primary_ips": [address] + ([address | {"id": 8, "ip": "198.51.100.99", "assignee_id": None, "assignee_type": "unassigned"}] if bad else []), "meta": pages},
        "/v1/floating_ips": {"floating_ips": [], "meta": pages},
        "/v1/certificates": {"certificates": [cert] + ([cert | {"id": 4, "domain_names": ["old.example"], "not_valid_after": "2027-01-04T00:00:00Z", "status": failed}] if bad else []), "meta": pages},
        "/v1/pricing": {"pricing": {"currency": "EUR", "vat_rate": "19.000000"}},
    })  # fmt: skip


# DigitalOcean


def digitalocean(bad: bool) -> dict[str, object]:
    region = {"name": "New York 3", "slug": "nyc3", "features": ["backups"], "available": True, "sizes": []}
    links = {"links": {"pages": {}}, "meta": {"total": 1}}

    def droplet(id: int, name: str, **changes):
        return {
            "id": id, "name": name, "memory": 1024, "vcpus": 1, "disk": 25, "locked": False, "status": "active", "created_at": "2025-07-21T18:37:44Z",
            "features": ["backups", "ipv6"], "backup_ids": [53893572], "next_backup_window": {"start": "2027-01-02T00:00:00Z", "end": "2027-01-02T23:00:00Z"}, "snapshot_ids": [],
            "image": {"id": 1, "name": "24.04 (LTS) x64", "type": "base", "distribution": "Ubuntu", "slug": "ubuntu-24-04-x64", "public": True, "regions": ["nyc3"], "created_at": "2025-05-14T18:43:32Z"},
            "volume_ids": [], "size": {"slug": "s-1vcpu-1gb", "memory": 1024, "vcpus": 1, "disk": 25, "transfer": 1, "price_monthly": 6, "price_hourly": 0.009, "regions": ["nyc3"], "available": True},
            "size_slug": "s-1vcpu-1gb", "region": region, "tags": ["web"],
            "networks": {"v4": [{"ip_address": "10.128.192.124", "netmask": "255.255.0.0", "gateway": "nil", "type": "private"},
                                {"ip_address": f"198.51.100.{id}", "netmask": "255.255.255.0", "gateway": "198.51.100.1", "type": "public"}], "v6": []},
        } | changes  # fmt: skip

    def rule(ports, addresses, protocol="tcp", **more):
        return {"protocol": protocol, "ports": ports, "sources": {"addresses": addresses}, **more}

    wide = ["0.0.0.0/0", "::/0"]
    walls = [{"id": "bb4b2611", "status": "succeeded", "created_at": "2025-05-23T21:24:00Z", "pending_changes": [], "name": "web", "droplet_ids": [], "tags": ["web"], "outbound_rules": [],
              "inbound_rules": [rule("443", wide), rule("22", ["203.0.113.0/24"]), rule("0", wide, "icmp"), rule("0", ["::/0"])]}]  # fmt: skip
    drops = [droplet(11, "web-1")]
    if bad:
        walls.append(walls[0] | {"id": "cc", "name": "loose", "droplet_ids": [12], "tags": [], "inbound_rules": [rule("0", wide), rule("27017", wide, action="deny")]})
        custom = droplet(1, "x")["image"] | {"name": "Ubuntu 16.04 golden", "type": "custom", "public": False}
        drops += [
            droplet(12, "api", features=[], backup_ids=[], next_backup_window=None, tags=[], image=droplet(1, "x")["image"] | {"name": "20.04 (LTS) x64"}),
            droplet(13, "idle", status="off", tags=[], image=custom),
        ]
    secret = {"uri": f"postgres://doadmin:{KEY}@db.example.com:25060", "database": "defaultdb", "host": "db.example.com", "port": 25060, "user": "doadmin", "password": KEY, "ssl": True}
    ids = ["9cc10173-e9ea-4176-9dbc-a4cee4c4ff30", "9cc10173-e9ea-4176-9dbc-a4cee4c4ff31"]
    db = {"id": ids[0], "name": "orders", "engine": "pg", "version": "17", "num_nodes": 2, "size": "db-s-2vcpu-4gb", "region": "nyc3", "status": "online", "created_at": "2025-01-11T18:37:36Z",
          "connection": secret, "users": [{"name": "doadmin", "role": "primary", "password": KEY}], "version_end_of_life": "2029-11-08T00:00:00Z"}  # fmt: skip
    trusted = {"rules": [{"uuid": "79f26d28", "cluster_uuid": ids[0], "type": "droplet", "value": "11", "created_at": "2025-11-14T20:30:28Z"}]}
    volume = {"id": "506f78a4", "droplet_ids": [11], "name": "data", "description": "", "size_gigabytes": 10, "created_at": "2025-03-02T17:00:49Z", "tags": [], "region": region}
    cert = {"id": "892071a0-bb95-49bc-8021-3afd67a210bf", "name": "web-cert", "not_after": "2027-03-01T00:00:00Z", "sha1_fingerprint": "dfcc", "created_at": "2025-02-08T16:02:37Z",
            "dns_names": ["shop.example"], "state": "verified", "type": "lets_encrypt"}  # fmt: skip
    return _at("https://api.digitalocean.com", {
        "/v2/account": {"account": {"droplet_limit": 25, "email": "owner@shop.example", "name": "Owner", "uuid": "b6fr89", "email_verified": True, "status": "active", "status_message": "",
                                    "team": {"uuid": "5df3e3004a17e242b7c20ca6c9fc25b701a47ece", "name": "Shop"}}},
        "/v2/droplets": {"droplets": drops, **links}, "/v2/firewalls": {"firewalls": walls, **links},
        "/v2/volumes": {"volumes": [volume] + ([volume | {"id": "507", "name": "left-over", "droplet_ids": [], "size_gigabytes": 200}] if bad else []), **links},
        "/v2/reserved_ips": {"reserved_ips": [{"ip": "198.51.100.77", "region": region, "droplet": None, "locked": False}] if bad else [], **links},
        "/v2/databases": {"databases": [db] + ([db | {"id": ids[1], "name": "customers", "engine": "mysql", "version": "8.0", "num_nodes": 1, "version_end_of_life": "2026-04-30T00:00:00Z"}] if bad else [])},
        f"/v2/databases/{ids[0]}/firewall": trusted, f"/v2/databases/{ids[1]}/firewall": {"rules": []},
        "/v2/certificates": {"certificates": [cert] + ([cert | {"name": "own", "dns_names": ["old.example"], "type": "custom", "not_after": "2027-01-01T00:00:00Z"}] if bad else []), **links},
    })  # fmt: skip


# Hostinger


def hostinger(bad: bool) -> dict[str, object]:
    page = {"current_page": 1, "per_page": 15, "total": 1}

    def vps(id: int, name: str, **changes):
        return {
            "id": id, "firewall_group_id": 65, "subscription_id": f"sub{id}", "data_center_id": 521, "plan": "KVM 4", "hostname": name, "state": "running", "actions_lock": "unlocked", "cpus": 4,
            "memory": 8192, "disk": 51200, "bandwidth": 1073741824, "ns1": "1.1.1.1", "ns2": None, "ipv4": [{"id": 5, "address": f"198.51.100.{id}", "ptr": None}], "ipv6": [],
            "template": {"id": 6523, "name": "Ubuntu 24.04 LTS", "description": "", "documentation": None}, "created_at": "2025-02-27T11:54:22Z",
        } | changes  # fmt: skip

    def rule(protocol, port, source, action="accept"):
        return {"id": 1, "action": action, "protocol": protocol, "port": port, "source": "any" if source == "any" else "custom", "source_detail": source}

    def bill(id: str, name: str, **changes):
        return {"id": id, "name": name, "status": "active", "billing_period": 1, "billing_period_unit": "month", "currency_code": "USD", "total_price": 1799, "renewal_price": 1799,
                "is_auto_renewed": True, "created_at": "2025-02-27T11:54:22Z", "expires_at": "2027-01-27T11:54:22Z", "next_billing_at": "2027-01-27T11:54:22Z"} | changes  # fmt: skip

    def domain(name: str, **changes):
        return {"id": 13632, "domain": name, "type": "domain", "status": "active", "created_at": "2025-02-27T11:54:22Z", "expires_at": "2027-09-27T11:54:22Z"} | changes

    def about(name: str, **changes):
        fine = {"status": "verified", "ends_at": None}
        return {"domain": name, "status": "active", "message": None, "is_privacy_protected": True, "is_lockable": True, "is_locked": True, "expires_at": "2027-09-27T11:54:22Z",
                "contact_verification": {"email": fine, "phone": fine, "contact_name": fine}} | changes  # fmt: skip

    def site(name: str, user: str):
        return {"domain": name, "vhost_type": "main", "is_enabled": True, "username": user, "client_id": 67890, "order_id": 12345, "created_at": "2025-08-14T10:00:00Z",
                "root_directory": "/home/x", "parent_domain": None, "website_type": "wordpress", "horizons_uuid": None}  # fmt: skip

    def backup(day: str):
        return {"id": 325, "size": 15240192, "restore_time": 3600, "location": "nl", "created_at": f"{day}T11:54:22Z"}

    machines, walls, sites = [vps(21, "srv21.hstgr.cloud")], [], [site("shop.example", "u1")]
    walls = [{"id": 65, "name": "web", "is_synced": True, "created_at": "2025-02-27T11:54:22Z", "updated_at": "2025-02-27T11:54:22Z",
              "rules": [rule("HTTPS", "443", "any"), rule("SSH", "22", "203.0.113.0/24"), rule("UDP", "1:65535", "any")]}]  # fmt: skip
    if bad:
        machines += [
            vps(22, "srv22.hstgr.cloud", firewall_group_id=None, template={"id": 1, "name": "CentOS 7", "description": "", "documentation": None}),
            vps(23, "srv23.hstgr.cloud", firewall_group_id=66, state="stopped"),
            vps(24, "srv24.hstgr.cloud", firewall_group_id=None, state="destroyed"),
        ]
        walls.append(walls[0] | {"id": 66, "name": "loose", "is_synced": False, "rules": [rule("MySQL", "3306", "any"), rule("SSH", "22", "any")]})
        sites.append(site("old.example", "u2"))
    clean = {"records": 0, "malicious": 0, "compromised": 0, "scanned_files": 193218, "scan_started_at": "2026-12-27T11:54:22Z", "scan_ended_at": None}
    house = {"malware_service": "monarx", "active_protection": "enabled", "malicious": 3, "malicious_non_remediated": 0, "compromised": 0, "compromised_non_remediated": 0}
    snap = {"archive_id": "57", "snapshot_id": "e0", "name": "x", "type": "files", "origin": "scheduled", "created_at": "2026-12-26T19:45:06Z", "size_bytes": 5}
    link = {"database_name": "u1_shop", "database_user": "u1_admin", "ip": "192.0.2.10"}
    safe = {"status": "active", "provider": "letsencrypt", "is_lifetime": True, "is_https_redirect_enabled": True, "expires_at": "2027-03-01T00:00:00Z", "last_error": None}
    vm, web = "/api/vps/v1/virtual-machines", "/api/hosting/v1/accounts"
    return _at("https://developers.hostinger.com", {
        vm: machines, "/api/vps/v1/firewall": {"data": walls, "meta": page | {"total": len(walls)}},
        f"{vm}/21/backups": {"data": [backup("2026-12-24")], "meta": page}, f"{vm}/22/backups": {"data": [], "meta": page | {"total": 0}},
        f"{vm}/23/backups": {"data": [backup("2026-09-01")], "meta": page},
        f"{vm}/21/monarx": clean, f"{vm}/22/monarx": clean | {"malicious": 4}, f"{vm}/23/monarx": Refuse(422, {"message": "Monarx is not installed", "correlation_id": "x"}),
        "/api/domains/v1/portfolio": [domain("shop.example")] + ([domain("old.example", expires_at="2027-01-09T00:00:00Z"), domain("new.example", status="pending_setup")] if bad else []),
        "/api/domains/v1/portfolio/shop.example": about("shop.example"), "/api/domains/v1/portfolio/old.example": about("old.example", is_locked=False),
        "/api/billing/v1/subscriptions": [bill("sub21", "KVM 4")] + ([bill("sub22", "KVM 4"), bill("sub23", "KVM 4"), bill("sub9", "Business hosting", is_auto_renewed=False, expires_at="2027-01-20T00:00:00Z", next_billing_at=None),
                                                                     bill("sub8", "Gone", status="cancelled", is_auto_renewed=False, expires_at="2025-01-20T00:00:00Z")] if bad else []),
        "/api/hosting/v1/websites": {"data": sites, "meta": page | {"total": len(sites)}},
        f"{web}/u1/websites/shop.example/ssl/status": safe, f"{web}/u2/websites/old.example/ssl/status": safe | {"status": "not_installed", "provider": None, "expires_at": None},
        f"{web}/u1/malware/overview": house, f"{web}/u2/malware/overview": house | {"malicious_non_remediated": 2},
        f"{web}/u1/databases/remote-connections": [link], f"{web}/u2/databases/remote-connections": [link | {"database_name": "u2_old", "ip": "%"}],
        f"{web}/u1/backups/snapshots": [snap], f"{web}/u2/backups/snapshots": [],
    })  # fmt: skip


# OVH


def ovh(bad: bool) -> dict[str, object]:
    p = "a" * 32

    def vps(name: str, state="running"):
        return {"name": name, "displayName": name.split(".")[0], "state": state, "zone": "Region OpenStack: os-gra1", "lockStatus": None, "cluster": "", "vcore": 2, "memoryLimit": 4096,
                "netbootMode": "local", "slaMonitoring": True, "keymap": None, "offerType": "ssd", "monitoringIpBlocks": []}  # fmt: skip

    def service(name: str, **changes):
        return {"domain": name, "expiration": "2027-10-01", "creation": "2024-10-01", "status": "ok", "renewalType": "automaticV2016", "canDeleteAtExpiration": True, "serviceId": 1,
                "contactAdmin": "aa1-ovh", "contactBilling": "aa1-ovh", "contactTech": "aa1-ovh", "renew": {"automatic": True, "deleteAtExpiration": False, "forced": False, "period": 1}} | changes  # fmt: skip

    def rule(n: int, action: str, protocol: str, port=None, source="any", **changes):
        return {"sequence": n, "action": action, "protocol": protocol, "source": source, "destination": "198.51.100.1/32", "destinationPort": port, "sourcePort": None, "tcpOption": None,
                "state": "ok", "rule": "", "creationDate": "2025-01-01T00:00:00+01:00", "fragments": None, "l3PacketLength": None} | changes  # fmt: skip

    def domain(name: str, **changes):
        return {"domain": name, "expirationDate": "2027-10-01T00:00:00+02:00", "renewalDate": "2027-09-01T00:00:00+02:00", "renewalState": "automatic_renew", "transferLockStatus": "locked",
                "state": "ok", "suspensionState": "not_suspended", "dnssecState": "enabled", "dnssecSupported": True, "nameServerType": "hosted", "offer": "gold"} | changes  # fmt: skip

    def machine(id: str, **changes):
        return {"id": id, "name": id, "region": "GRA11", "status": "ACTIVE", "created": "2025-01-01T00:00:00Z", "flavorId": "b", "imageId": "c", "planCode": "b3-8.consumption",
                "ipAddresses": [{"ip": "203.0.113.50", "type": "public", "version": 4, "gatewayIp": None, "networkId": "n"}], "rescuePassword": KEY, "monthlyBilling": None,
                "image": {"id": "c", "name": "Ubuntu 24.04", "region": "GRA11", "status": "active", "type": "linux", "visibility": "public", "user": "ubuntu", "size": 3, "minDisk": 0, "minRam": 0, "creationDate": "2025-01-01T00:00:00Z"}} | changes  # fmt: skip

    def volume(id: str, used: list):
        return {"id": id, "name": id, "region": "GRA11", "size": 100, "attachedTo": used, "status": "in-use" if used else "available", "type": "classic", "creationDate": "2025-01-01T00:00:00Z", "bootable": False, "description": ""}

    def database(id: str, **changes):
        return {"id": id, "description": "orders", "engine": "postgresql", "version": "17", "plan": "business", "status": "READY", "nodeNumber": 2, "openstackRegion": "GRA", "flavor": "db1-7",
                "networkType": "public", "ipRestrictions": [{"ip": "203.0.113.0/24", "description": "", "status": "READY"}], "backups": {"regions": ["GRA"], "time": "03:00:00"}, "deletionProtection": True} | changes  # fmt: skip

    good, loose, metal = "vps-1.vps.ovh.net", "vps-2.vps.ovh.net", "ns1.ip-198-51-100.eu"
    dbs = ["10000000-0000-0000-0000-000000000001", "10000000-0000-0000-0000-000000000002"]
    wall = {"ipOnFirewall": "198.51.100.1", "enabled": True, "state": "ok"}
    answers = {
        "/auth/time": 1767090000, "/auth/details": {"account": "aa1-ovh", "allowedRoutes": [{"method": "GET", "path": "/*"}] + ([{"method": "DELETE", "path": "/*"}] if bad else []), "identities": [], "method": "account"},
        "/vps": [good] + ([loose] if bad else []), "/dedicated/server": [metal] if bad else [], "/domain": ["shop.example"] + (["old.example"] if bad else []), "/cloud/project": [p, "b" * 32],
        f"/vps/{good}": vps(good), f"/vps/{good}/ips": ["198.51.100.1", "2001:db8::1"], f"/vps/{good}/images/current": {"id": "x", "name": "Debian 12"}, f"/vps/{good}/serviceInfos": service(good),
        f"/vps/{good}/automatedBackup": {"state": "enabled", "rotation": 7, "schedule": "03:00:00", "serviceResourceName": good},
        "/ip/198.51.100.1/32/firewall": ["198.51.100.1"], "/ip/198.51.100.1/32/firewall/198.51.100.1": wall, "/ip/198.51.100.1/32/firewall/198.51.100.1/rule": [0, 1, 2, 3, 19],
        **{f"/ip/198.51.100.1/32/firewall/198.51.100.1/rule/{r['sequence']}": r for r in (rule(0, "permit", "tcp", tcpOption="established"), rule(1, "permit", "tcp", "eq 443"), rule(2, "permit", "tcp", "eq 22", "203.0.113.0/24"), rule(3, "permit", "icmp"), rule(19, "deny", "ipv4"))},
        "/domain/shop.example": domain("shop.example"), f"/cloud/project/{p}": {"project_id": p, "projectName": "x", "description": "shop", "status": "ok"},
        f"/cloud/project/{'b' * 32}": {"project_id": "b" * 32, "projectName": "y", "description": "closed", "status": "suspended" if bad else "deleted"},
        f"/cloud/project/{p}/instance": [machine("app")] + ([machine("job", status="SHUTOFF")] if bad else []),
        f"/cloud/project/{p}/region/GRA11/workflow/backup": [{"id": "w", "name": "daily", "instanceId": "app", "cron": "0 3 * * *", "backupName": "b", "createdAt": "2025-01-01T00:00:00Z", "executions": []}],
        f"/cloud/project/{p}/volume": [volume("data", ["app"])] + ([volume("left-over", [])] if bad else []),
        f"/cloud/project/{p}/storage": [{"id": "s1", "name": "private-files", "region": "GRA", "containerType": "private", "storedBytes": 1, "storedObjects": 1, "archive": False}]
        + ([{"id": "s2", "name": "invoices", "region": "GRA", "containerType": "public", "storedBytes": 1, "storedObjects": 1, "archive": False}] if bad else []),
        f"/cloud/project/{p}/database/service": dbs[:2 if bad else 1], f"/cloud/project/{p}/database/service/{dbs[0]}": database(dbs[0]),
        f"/cloud/project/{p}/database/service/{dbs[1]}": database(dbs[1], description="customers", version="12", nodeNumber=1, deletionProtection=False, ipRestrictions=[{"ip": "0.0.0.0/0", "description": "", "status": "READY"}]),
    }  # fmt: skip
    if bad:
        answers |= {
            f"/vps/{loose}": vps(loose, "stopped"), f"/vps/{loose}/ips": ["198.51.100.2"], f"/vps/{loose}/images/current": {"id": "x", "name": "Ubuntu 18.04"},
            f"/vps/{loose}/serviceInfos": service(loose, expiration="2027-01-05", renew={"automatic": False, "deleteAtExpiration": False, "forced": False, "period": 1}),
            "/ip/198.51.100.2/32/firewall": ["198.51.100.2"], "/ip/198.51.100.2/32/firewall/198.51.100.2": wall | {"ipOnFirewall": "198.51.100.2"},
            "/ip/198.51.100.2/32/firewall/198.51.100.2/rule": [1], "/ip/198.51.100.2/32/firewall/198.51.100.2/rule/1": rule(1, "permit", "tcp", "eq 443"),
            f"/dedicated/server/{metal}": {"name": metal, "ip": "198.51.100.3", "os": "debian12_64", "state": "hacked", "powerState": "poweron", "region": "eu-west-gra", "datacenter": "gra1", "reverse": None, "monitoring": True, "rack": "x", "serverId": 1, "supportLevel": "pro", "professionalUse": False, "noIntervention": False, "newUpgradeSystem": True, "availabilityZone": "eu-west-gra-a"},
            f"/dedicated/server/{metal}/ips": ["198.51.100.3/32", "2001:db8:3::/64"], f"/dedicated/server/{metal}/serviceInfos": service(metal), "/ip/198.51.100.3/32/firewall": [],
            "/domain/old.example": domain("old.example", expirationDate="2027-01-20T00:00:00+01:00", renewalState="manual_renew", transferLockStatus="unlocked"),
        }  # fmt: skip
    return _at("https://api.eu.ovhcloud.com/1.0", answers)


# Google


def google(bad: bool) -> dict[str, object]:
    p, robot = "shop-prod-1", "1234-compute@developer.gserviceaccount.com"
    root = f"https://www.googleapis.com/compute/v1/projects/{p}"
    zone, net = f"{root}/zones/europe-west1-b", f"{root}/global/networks/default"

    def rule(name: str, ports, sources=("0.0.0.0/0",), allow=True, protocol="tcp", **changes):
        entry = [{"IPProtocol": protocol} | ({"ports": ports} if ports else {})]
        return {"name": name, "direction": "INGRESS", "disabled": False, "network": net, "priority": 1000, "sourceRanges": list(sources), ("allowed" if allow else "denied"): entry} | changes

    def disk(name: str, image: str, **changes):
        return {"name": name, "selfLink": f"{zone}/disks/{name}", "zone": zone, "sizeGb": "20", "status": "READY", "users": [f"{zone}/instances/x"], "type": f"{zone}/diskTypes/pd-balanced",
                "sourceImage": f"https://www.googleapis.com/compute/v1/projects/ubuntu-os-cloud/global/images/{image}", "resourcePolicies": [f"{root}/regions/europe-west1/resourcePolicies/daily"],
                "licenses": [], "creationTimestamp": "2025-01-01T00:00:00.000-07:00"} | changes  # fmt: skip

    def vm(name: str, **changes):
        return {"id": "1", "name": name, "zone": zone, "status": "RUNNING", "deletionProtection": True, "tags": {"items": ["web"], "fingerprint": "x"}, "creationTimestamp": "2025-01-01T00:00:00.000-07:00",
                "networkInterfaces": [{"network": net, "networkIP": "10.132.0.2", "accessConfigs": [{"name": "External NAT", "type": "ONE_TO_ONE_NAT", "natIP": "203.0.113.20"}]}],
                "disks": [{"source": f"{zone}/disks/{name}", "boot": True, "deviceName": name, "autoDelete": True, "licenses": []}],
                "serviceAccounts": [{"email": f"web@{p}.iam.gserviceaccount.com", "scopes": ["https://www.googleapis.com/auth/logging.write"]}]} | changes  # fmt: skip

    def database(name: str, version: str, networks=(), **settings):
        return {"name": name, "databaseVersion": version, "region": "europe-west1", "state": "RUNNABLE", "instanceType": "CLOUD_SQL_INSTANCE", "ipAddresses": [], "settings": {
            "tier": "db-f1-micro", "availabilityType": "REGIONAL", "deletionProtectionEnabled": True, "activationPolicy": "ALWAYS", "backupConfiguration": {"enabled": True, "pointInTimeRecoveryEnabled": True},
            "ipConfiguration": {"ipv4Enabled": bool(networks), "sslMode": "ENCRYPTED_ONLY", "authorizedNetworks": [{"value": n, "name": "", "kind": "sql#aclEntry"} for n in networks]}} | settings}  # fmt: skip

    def bucket(name: str, **changes):
        return {"name": name, "location": "EU", "iamConfiguration": {"publicAccessPrevention": "inherited", "uniformBucketLevelAccess": {"enabled": True}}, "softDeletePolicy": {"retentionDurationSeconds": "604800"}} | changes

    def program(name: str, ready: str, env: list):
        return {"apiVersion": "serving.knative.dev/v1", "kind": "Service", "metadata": {"name": name, "namespace": "1234", "labels": {"cloud.googleapis.com/location": "europe-west1"}},
                "spec": {"template": {"spec": {"containers": [{"image": "eu.gcr.io/x", "env": env}], "serviceAccountName": robot}}},
                "status": {"url": "https://x.run.app", "conditions": [{"type": "Ready", "status": ready, "message": "The container failed to start" if ready == "False" else ""}]}}  # fmt: skip

    def key(id: str, made: str):
        return {"name": f"projects/{p}/serviceAccounts/x/keys/{id}", "keyType": "USER_MANAGED", "keyAlgorithm": "KEY_ALG_RSA_2048", "validAfterTime": made, "validBeforeTime": "9999-12-31T23:59:59Z", "keyOrigin": "GOOGLE_PROVIDED"}

    rules = [rule("default-allow-internal", ["0-65535"], ["10.128.0.0/9"]), rule("web", ["80", "443"], targetTags=["web"]), rule("ssh-home", ["22"], ["203.0.113.0/24"]), rule("ping", None, protocol="icmp")]
    vms, disks = [vm("web-1")], [disk("web-1", "ubuntu-2404-noble-amd64-v20261001")]
    members = [{"role": "roles/owner", "members": ["user:owner@shop.example"]}, {"role": "roles/editor", "members": ["serviceAccount:1234@cloudservices.gserviceaccount.com"]}]
    # Healthy: an account that only builds, a right with an end, and an app that may read secrets
    builder, web, usual, site = (f"serviceAccount:{name}" for name in (f"build@{p}.iam.gserviceaccount.com", f"web@{p}.iam.gserviceaccount.com", "1234-compute@developer.gserviceaccount.com", f"site@{p}.iam.gserviceaccount.com"))
    members += [{"role": "roles/run.admin", "members": [builder]}, {"role": "roles/iam.serviceAccountUser", "members": [builder, web]}, {"role": "roles/secretmanager.secretAccessor", "members": [web, usual]},
                {"role": "roles/run.developer", "members": [web], "condition": {"title": "one day", "expression": 'request.time < timestamp("2025-01-01T00:00:00Z")'}}]  # fmt: skip
    keys = [{"uid": "k1", "displayName": "Map on the website", "name": "projects/1/locations/global/keys/k1", "createTime": "2025-01-01T00:00:00Z",
             "restrictions": {"apiTargets": [{"service": "maps-backend.googleapis.com"}], "browserKeyRestrictions": {"allowedReferrers": ["shop.example"]}}}]  # fmt: skip
    addresses = [{"name": "web", "address": "203.0.113.20", "status": "IN_USE", "addressType": "EXTERNAL", "region": f"{root}/regions/europe-west1"}]
    certs = [{"name": "web", "type": "MANAGED", "expireTime": "2027-03-01T00:00:00.000-07:00", "managed": {"status": "ACTIVE", "domains": ["shop.example"]}}]
    dbs, buckets, programs = [database("orders", "POSTGRES_17")], [bucket("shop-private")], [program("shop", "True", [{"name": "PORT_NAME", "value": "http-main"}, {"name": "DATABASE_URL", "value": "postgres://shop:$(DB_PASSWORD)@10.0.0.3/shop"}, {"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"key": "1", "name": "db"}}}])]
    robots = [{"email": f"web@{p}.iam.gserviceaccount.com", "name": "x", "uniqueId": "1", "disabled": False}]
    if bad:
        rules += [rule("db-open", ["5432"], targetTags=["db"]), rule("rdp", ["3389"]), rule("no-rdp", ["3389"], allow=False, priority=100, targetTags=["db", "web"]),
                  rule("old-app", ["6379", "9200"], targetTags=["gone"]), rule("off", None, protocol="all", disabled=True)]  # fmt: skip
        vms.append(vm("shop-db", tags={"items": ["db"], "fingerprint": "x"}, deletionProtection=False, serviceAccounts=[{"email": robot, "scopes": ["https://www.googleapis.com/auth/cloud-platform"]}]))
        disks += [disk("shop-db", "ubuntu-2004-focal-v20240101", resourcePolicies=[]), disk("left-over", "debian-12-bookworm-v20260909", users=[], lastDetachTimestamp="2026-03-01T00:00:00.000-07:00")]
        members += [{"role": "roles/editor", "members": [f"serviceAccount:{robot}"]}, {"role": "roles/viewer", "members": ["allAuthenticatedUsers"]}]
        keys += [{"uid": "k2", "displayName": "Generative Language API Key", "name": "projects/1/locations/global/keys/k2", "createTime": "2025-01-01T00:00:00Z"}]
        addresses.append(addresses[0] | {"name": "spare", "address": "203.0.113.99", "status": "RESERVED"})
        certs.append({"name": "own", "type": "SELF_MANAGED", "expireTime": "2027-01-01T00:00:00.000-07:00"})
        dbs.append(database("customers", "MYSQL_5_7", ["0.0.0.0/0"], availabilityType="ZONAL", deletionProtectionEnabled=False, backupConfiguration={"enabled": False},
                            ipConfiguration={"ipv4Enabled": True, "sslMode": "ALLOW_UNENCRYPTED_AND_ENCRYPTED", "authorizedNetworks": [{"value": "0.0.0.0/0", "name": "all", "kind": "sql#aclEntry"}]}))  # fmt: skip
        buckets.append(bucket("shop-exports", softDeletePolicy={"retentionDurationSeconds": "0"}))
        members += [{"role": "roles/run.admin", "members": [site]}, {"role": "roles/iam.serviceAccountUser", "members": [site]}]
        programs.append(program("site", "True", []))
        programs[-1]["spec"]["template"]["spec"]["serviceAccountName"] = site.split(":")[1]
        programs.append(program("worker", "False", [{"name": "STRIPE", "value": "sk_live_" + "a1" * 12}, {"name": "ADMIN_TOKEN", "value": "abcdefgh1234"}]))
        robots.append({"email": robot, "name": "y", "uniqueId": "2", "disabled": False})

    def zones(field: str, items: list):
        return {"items": {"zones/europe-west1-b": {field: items}, "zones/us-west1-a": {"warning": {"code": "NO_RESULTS_ON_PAGE", "message": "none"}}}}

    c, iam = f"https://compute.googleapis.com/compute/v1/projects/{p}", f"https://iam.googleapis.com/v1/projects/{p}/serviceAccounts"
    everyone = {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}
    answers = {
        f"{c}/global/firewalls": {"items": rules}, f"{c}/global/snapshots": {}, f"{c}/aggregated/instances": zones("instances", vms), f"{c}/aggregated/disks": zones("disks", disks),
        f"{c}/aggregated/resourcePolicies": {"items": {"regions/europe-west1": {"resourcePolicies": [{"name": "daily", "selfLink": f"{root}/regions/europe-west1/resourcePolicies/daily", "status": "READY", "snapshotSchedulePolicy": {"schedule": {"dailySchedule": {"daysInCycle": 1, "startTime": "03:00"}}, "retentionPolicy": {"maxRetentionDays": 14}}}]}}},
        f"{c}/aggregated/addresses": zones("addresses", addresses), f"{c}/aggregated/sslCertificates": zones("sslCertificates", certs),
        f"https://sqladmin.googleapis.com/v1/projects/{p}/instances": {"items": dbs}, "https://storage.googleapis.com/storage/v1/b": {"items": buckets},
        "https://storage.googleapis.com/storage/v1/b/shop-private/iam": {"bindings": [{"role": "roles/storage.admin", "members": [f"projectOwner:{p}"]}]},
        "https://storage.googleapis.com/storage/v1/b/shop-exports/iam": everyone, f"https://cloudresourcemanager.googleapis.com/v1/projects/{p}": {"projectId": p, "projectNumber": "1234", "name": "Shop", "lifecycleState": "ACTIVE"},
        iam: {"accounts": robots}, f"{iam}/web@{p}.iam.gserviceaccount.com/keys": {"keys": [key("new", "2026-12-01T00:00:00Z")]}, f"{iam}/{robot}/keys": {"keys": [key("abcdef0123456789", "2024-01-01T00:00:00Z")]},
        f"https://run.googleapis.com/apis/serving.knative.dev/v1/namespaces/{p}/services": {"items": programs, "metadata": {}}, f"https://apikeys.googleapis.com/v2/projects/{p}/locations/global/keys": {"keys": keys},
        f"https://cloudbilling.googleapis.com/v1/projects/{p}/billingInfo": {"name": f"projects/{p}/billingInfo", "projectId": p, "billingAccountName": "billingAccounts/012345-567890-ABCDEF", "billingEnabled": True},
        "https://billingbudgets.googleapis.com/v1/billingAccounts/012345-567890-ABCDEF/budgets": {} if bad else {"budgets": [{"name": "x", "displayName": "Monthly"}]},
    }  # fmt: skip
    return {f"GET {k}": v for k, v in answers.items()} | {f"POST https://cloudresourcemanager.googleapis.com/v1/projects/{p}:getIamPolicy": {"bindings": members, "etag": "x", "version": 1}}


# Azure


def azure(bad: bool) -> dict[str, object]:
    group = f"/subscriptions/{SUB}/resourceGroups/Shop"
    n, c = f"{group}/providers/Microsoft.Network", f"{group}/providers/Microsoft.Compute"

    def thing(id: str, type: str, properties: dict, **more):
        return {"id": id, "name": id.rsplit("/", 1)[-1], "type": type, "kind": "", "location": "westeurope", "sku": None, "managedBy": "", "properties": properties} | more

    def rule(priority: int, access: str, port, source="*", protocol="Tcp", **more):
        return {"name": f"r{priority}", "properties": {"priority": priority, "access": access, "direction": "Inbound", "protocol": protocol, "sourceAddressPrefix": source, "sourcePortRange": "*",
                                                      "destinationAddressPrefix": "*", "destinationPortRange": port} | more}  # fmt: skip

    def machine(name: str, wall: str | None, subnet: str, power="running", ip="203.0.113.60", sku="Standard", image=("ubuntu-24_04-lts", "server")):
        net = {"networkSecurityGroup": {"id": f"{n}/networkSecurityGroups/{wall}"}} if wall else {}
        return [
            thing(f"{c}/virtualMachines/{name}", "microsoft.compute/virtualmachines", {"provisioningState": "Succeeded", "networkProfile": {"networkInterfaces": [{"id": f"{n}/networkInterfaces/{name}"}]},
                  "storageProfile": {"imageReference": {"publisher": "canonical", "offer": image[0], "sku": image[1], "version": "latest"}}, "extended": {"instanceView": {"powerState": {"code": f"PowerState/{power}", "displayStatus": "x"}}}}),
            thing(f"{n}/networkInterfaces/{name}", "microsoft.network/networkinterfaces", {"ipConfigurations": [{"name": "a", "properties": {"privateIPAddress": "10.0.1.4", "publicIPAddress": {"id": f"{n}/publicIPAddresses/{name}".upper()}, "subnet": {"id": f"{n}/virtualNetworks/v/subnets/{subnet}"}}}]} | net),
            thing(f"{n}/publicIPAddresses/{name}", "microsoft.network/publicipaddresses", {"ipAddress": ip, "ipConfiguration": {"id": "x"}, "publicIPAllocationMethod": "Static"}, sku={"name": sku, "tier": "Regional"}),
        ]  # fmt: skip

    def database(name: str, version: str, mode: str):
        return thing(f"{group}/providers/Microsoft.DBforPostgreSQL/flexibleServers/{name}", "microsoft.dbforpostgresql/flexibleservers", {"version": version, "state": "Ready", "network": {"publicNetworkAccess": "Enabled"},
                     "backup": {"backupRetentionDays": 7, "geoRedundantBackup": "Disabled"}, "highAvailability": {"mode": mode, "state": "Healthy"}})  # fmt: skip

    def store(name: str, public: bool):
        return thing(f"{group}/providers/Microsoft.Storage/storageAccounts/{name}", "microsoft.storage/storageaccounts", {"allowBlobPublicAccess": public, "minimumTlsVersion": "TLS1_2", "networkAcls": {"defaultAction": "Allow"}, "publicNetworkAccess": "Enabled"}, kind="StorageV2")

    home = [rule(100, "Allow", "443", "Internet"), rule(110, "Allow", "22", "203.0.113.0/24"), rule(120, "Allow", "*", "VirtualNetwork", "*")]
    walls = [thing(f"{n}/networkSecurityGroups/web", "microsoft.network/networksecuritygroups", {"securityRules": home}),
             thing(f"{n}/networkSecurityGroups/loose", "microsoft.network/networksecuritygroups", {"securityRules": [rule(100, "Deny", "3389"), rule(200, "Allow", None, destinationPortRanges=["3389", "1433", "5432"])]}),
             thing(f"{n}/networkSecurityGroups/sub", "microsoft.network/networksecuritygroups", {"securityRules": [rule(100, "Allow", "1000-1500"), rule(101, "Allow", "3389")]})]  # fmt: skip
    subnets = [{"id": f"{n}/virtualNetworks/v/subnets/open", "name": "open", "properties": {"addressPrefix": "10.0.1.0/24"}},
               {"id": f"{n}/virtualNetworks/v/subnets/walled", "name": "walled", "properties": {"addressPrefix": "10.0.2.0/24", "networkSecurityGroup": {"id": f"{n}/networkSecurityGroups/sub"}}}]  # fmt: skip
    disk = {"diskSizeGB": 64, "diskState": "Attached", "timeCreated": "2025-01-01T00:00:00Z", "provisioningState": "Succeeded"}
    all_ = [*machine("web-1", "web", "open"), *walls, thing(f"{n}/virtualNetworks/v", "microsoft.network/virtualnetworks", {"subnets": subnets}),
            thing(f"{c}/disks/web-1", "microsoft.compute/disks", disk, managedBy=f"{c}/virtualMachines/web-1"), database("orders", "17", "ZoneRedundant"), store("shopprivate", False)]  # fmt: skip
    if bad:
        all_ += [*machine("sql", "loose", "walled", ip="203.0.113.61", image=("0001-com-ubuntu-server-focal", "20_04-lts-gen2")), *machine("closed", None, "open", power="deallocated", ip="203.0.113.62"),
                 *machine("legacy", None, "open", power="stopped", ip="203.0.113.63", sku="Basic"), thing(f"{c}/disks/left-over", "microsoft.compute/disks", disk | {"diskState": "Unattached", "LastOwnershipUpdateTime": "2026-02-01T00:00:00Z"}),
                 thing(f"{n}/publicIPAddresses/spare", "microsoft.network/publicipaddresses", {"ipAddress": "203.0.113.99"}, sku={"name": "Standard"}), database("customers", "12", "Disabled"), store("shopexports", True)]  # fmt: skip
    kept = [{"id": f"{c}/virtualMachines/{name}".lower(), "state": "Protected"} for name in ("web-1", "closed", "legacy")]

    def ask(query: dict, body: dict):
        assert body["subscriptions"] == [SUB]
        rows = kept if body["query"].startswith("recoveryservicesresources") else all_
        start = int(body["options"].get("$skipToken", 0))  # two pages, to test that both are read
        part = rows[start : start + 9]
        more = {"$skipToken": str(start + 9)} if start + 9 < len(rows) else {}
        return {"totalRecords": len(rows), "count": len(part), "resultTruncated": "false", "facets": [], "data": part, **more}

    pg, st = f"{group}/providers/Microsoft.DBforPostgreSQL/flexibleServers", f"{group}/providers/Microsoft.Storage/storageAccounts"
    keep, drop = {"deleteRetentionPolicy": {"enabled": True, "days": 7}}, {"deleteRetentionPolicy": {"enabled": False}}
    locks = [f"/subscriptions/{SUB}/resourcegroups/shop/providers/Microsoft.Compute/virtualMachines/{x}" for x in ("web-1", "closed", "legacy")] + [f"{pg}/orders"]
    return _at("https://management.azure.com", {
        "POST /providers/Microsoft.ResourceGraph/resources": ask, f"/subscriptions/{SUB}": {"id": f"/subscriptions/{SUB}", "subscriptionId": SUB, "displayName": "Shop", "state": "Enabled", "tenantId": SUB},
        f"/subscriptions/{SUB}/providers/Microsoft.Authorization/locks": {"value": [{"id": f"{x}/providers/Microsoft.Authorization/locks/keep", "name": "keep", "type": "Microsoft.Authorization/locks", "properties": {"level": "CanNotDelete"}} for x in locks]},
        f"{pg}/orders/firewallRules": {"value": [{"id": "x", "name": "office", "type": "x", "properties": {"startIpAddress": "203.0.113.0", "endIpAddress": "203.0.113.255"}}]},
        f"{pg}/customers/firewallRules": {"value": [{"id": "x", "name": "AllowAll", "type": "x", "properties": {"startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255"}}]},
        f"{st}/shopprivate/blobServices/default": {"id": "x", "name": "default", "type": "x", "properties": keep}, f"{st}/shopexports/blobServices/default": {"id": "x", "name": "default", "type": "x", "properties": drop},
        f"{st}/shopexports/blobServices/default/containers": {"value": [{"id": "x", "name": "invoices", "type": "x", "properties": {"publicAccess": "Container"}}, {"id": "x", "name": "b", "type": "x", "properties": {"publicAccess": "None"}}]},
    })  # fmt: skip


WORLDS = {"google": google, "azure": azure, "digitalocean": digitalocean, "hetzner": hetzner, "hostinger": hostinger, "ovh": ovh}
OVH_LOGIN = {"endpoint": "ovh-eu", "application_key": "app", "application_secret": KEY, "consumer_key": KEY + "2"}


def cloud(kind: str, routes: dict[str, object] | bool):
    """(the adapter, the pretend internet behind it)"""
    from oortia.cloud import company

    web = Pretend(WORLDS[kind](routes) if isinstance(routes, bool) else routes)
    make = company(kind)
    if kind == "google":
        return make("shop-prod-1", KEY, web, NOW), web
    if kind == "azure":
        return make(SUB, KEY, web, NOW), web
    return make(OVH_LOGIN if kind == "ovh" else KEY, web, NOW), web
