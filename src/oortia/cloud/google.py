"""Google Cloud, one project at a time. Formats: https://compute.googleapis.com/$discovery/rest?version=v1 and its sisters."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any

from ..models import Finding
from ..redact import replace_them, settings_with_secrets
from ..scan import Registry, Skip
from . import logins
from .checks import Context, explain
from .door import Door, Refused
from .facts import (
    WATCHED,
    Address,
    Bucket,
    Certificate,
    Cloud,
    Database,
    Disk,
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

PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,61}[a-z0-9]$")
_P = r"[a-z0-9-]+"
#: service -> (home, what may be read, what may be asked with POST)
APIS: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    "compute": (
        "https://compute.googleapis.com",
        (
            rf"/compute/v1/projects/{_P}/global/(firewalls|snapshots)",
            rf"/compute/v1/projects/{_P}/aggregated/(instances|disks|addresses|sslCertificates|resourcePolicies)",
        ),
        (),
    ),
    "sqladmin": ("https://sqladmin.googleapis.com", (rf"/v1/projects/{_P}/instances",), ()),
    "storage": ("https://storage.googleapis.com", (r"/storage/v1/b", r"/storage/v1/b/[a-z0-9._-]+/iam"), ()),
    "cloudresourcemanager": ("https://cloudresourcemanager.googleapis.com", (rf"/v1/projects/{_P}",), (rf"/v1/projects/{_P}:getIamPolicy",)),
    "iam": ("https://iam.googleapis.com", (rf"/v1/projects/{_P}/serviceAccounts(/[a-z0-9@.-]+/keys)?",), ()),
    "run": ("https://run.googleapis.com", (rf"/apis/serving\.knative\.dev/v1/namespaces/{_P}/services",), ()),
    "apikeys": ("https://apikeys.googleapis.com", (rf"/v2/projects/{_P}/locations/global/keys",), ()),
    "cloudbilling": ("https://cloudbilling.googleapis.com", (rf"/v1/projects/{_P}/billingInfo",), ()),
    "billingbudgets": ("https://billingbudgets.googleapis.com", (r"/v1/billingAccounts/[A-Z0-9-]+/budgets",), ()),
}
#: Google's own numbers for the gcloud program. An error that names one of these is not about the person's project.
_GCLOUD = re.compile(r"\b(32555940559|764086051850)\b|quota project", re.I)


#: When one of these is off, nothing of its kind can run. For the others, "off" only means that nobody can look.
_OFF_MEANS_EMPTY = {"compute", "sqladmin", "run"}


def _last(url: Any) -> str:
    return str(url or "").rsplit("/", 1)[-1]


def _where(url: Any) -> str:
    """The part of an address that names one thing. Google writes the rest of it in several ways."""
    return str(url or "").rsplit("/projects/", 1)[-1]


#: What everyone can do with these roles. All other roles on a storage can read the files.
_VERBS = {"roles/storage.objectCreator": "put", "roles/storage.legacyBucketReader": "list the", "roles/storage.legacyBucketWriter": "put"}


#: Rights over the whole project that let a program get more rights than it was given.
_MORE_RIGHTS = {
    "roles/resourcemanager.projectIamAdmin": "It may give itself every role on the project",
    "roles/iam.securityAdmin": "It may give itself every role on the project",
    "roles/iam.serviceAccountTokenCreator": "It may act as every other service account",
    "roles/iam.serviceAccountKeyAdmin": "It may make keys for every service account",
    "roles/iam.serviceAccountAdmin": "It may give itself rights over every service account",
}
#: With one of these and the role Service Account User, it can start a program that runs as any other service account.
_STARTS_PROGRAMS = {
    "roles/run.admin", "roles/run.developer", "roles/cloudfunctions.admin", "roles/cloudfunctions.developer", "roles/cloudbuild.builds.editor",
    "roles/compute.admin", "roles/compute.instanceAdmin", "roles/compute.instanceAdmin.v1",
}  # fmt: skip


class Google(Cloud):
    kind, label = "google", "Google Cloud"
    covers = ("servers", "disks", "addresses", "databases", "buckets", "certificates")
    part = "project ID"
    login = "The roles Viewer and Security Reviewer on the project are enough. Google then refuses every change made with it."
    blind = (
        ("performance", "How busy servers and databases are", "OORTIA does not read Google's measurements yet."),
        ("cost", "Your bill", "Google shows it only in the console and in exports."),
        ("security", "Load balancers", "OORTIA does not read yet which ports they pass on to your servers."),
        (
            "security",
            "Firewall policies, of the network or your whole organization",
            "OORTIA reads the normal firewall rules only. A policy can open or close more.",
        ),
        ("security", "Files made public one by one, with old-style access lists", "OORTIA reads the rights of a whole storage only."),
        (
            "reliability",
            "Google Kubernetes Engine, Cloud Run jobs, older Cloud Functions, Firestore, BigQuery and queues",
            "OORTIA does not read these at Google yet.",
        ),
        ("backups", "Google's Backup and DR service", "OORTIA sees snapshots and database backups only."),
    )

    def __init__(self, project: str, token: str = "", opener: Any = None, now: datetime | None = None) -> None:
        super().__init__(now)
        if not PROJECT.match(project):
            raise Skip(f"{project[:80]!r} is not a Google project ID.", "To see yours, run: gcloud projects list")
        self.project, self._token = project, token
        self._charge: set[str] = set()  # services that want to know which project asks

        def headers(service: str):
            def make(url: str) -> dict[str, str]:
                self._token = self._token or logins.google_token()
                extra = {"X-Goog-User-Project": self.project} if service in self._charge else {}
                return {"Authorization": f"Bearer {self._token}"} | extra

            return make

        self.doors = {name: Door(home, reads, headers(name), questions, opener) for name, (home, reads, questions) in APIS.items()}

    @classmethod
    def open(cls, name: str = "") -> Google:
        return cls(name, logins.google_token())

    @classmethod
    def usual(cls) -> str:
        return logins.ask("gcloud", "config", "get-value", "project").splitlines()[-1].strip()

    def read(self, service: str, path: str, body: Any = None, **query: Any) -> Any:
        door = self.doors[service]

        def go() -> Any:
            return door.get(path, **query) if body is None else door.ask(path, body, **query)

        try:
            return go()
        except Refused as error:
            if error.status == 403 and _GCLOUD.search(error.message) and service not in self._charge:
                self._charge.add(service)
                return go()
            raise

    def pages(self, service: str, path: str, field: str, **query: Any) -> list[Any]:
        """Every page of a list."""
        found: list[Any] = []
        for _ in range(200):
            try:
                answer = self.read(service, path, **query)
            except Refused as error:
                if error.code in ("SERVICE_DISABLED", "accessNotConfigured") and not _GCLOUD.search(error.message):
                    if service in _OFF_MEANS_EMPTY:
                        return []
                    raise Skip(
                        f"{service}.googleapis.com is off in this project, so nobody can ask for this list.", "Look at it in Google's console."
                    ) from None
                raise
            part = answer.get(field) or []
            if isinstance(part, dict):  # one group for each zone
                unread = [k for k, v in part.items() if (v.get("warning") or {}).get("code") not in (None, "NO_RESULTS_ON_PAGE")]
                if unread or answer.get("unreachables"):
                    raise Skip(f"Google could not read {', '.join(map(_last, unread[:3])) or 'some places'} at this moment.", "Repeat the check.")
                part = [item for group in part.values() for kind, items in group.items() if kind != "warning" for item in items]
            found += part
            if service == "run":  # it has its own way
                if away := answer.get("unreachable"):
                    self.note("security", f"Cloud Run in {', '.join(map(str, away[:5]))}", "Google could not reach these places at this moment.")
                word, more = "continue", (answer.get("metadata") or {}).get("continue")
            else:
                word, more = "pageToken", answer.get("nextPageToken")
            if not more:
                return found
            query[word] = more
        raise Skip("There are more things here than OORTIA can read.")

    def compute(self, what: str) -> list[Any]:
        return self._memo.get(("compute", what), lambda: self.pages("compute", f"/compute/v1/projects/{self.project}/{what}", "items", maxResults=500))

    def who(self) -> str:
        return self.read("cloudresourcemanager", f"/v1/projects/{self.project}")["projectId"]

    # The common facts

    @staticmethod
    def _guards(rule: dict[str, Any], vm: dict[str, Any], card: dict[str, Any]) -> bool:
        """Is this rule about this network card of this server?"""
        if _where(rule.get("network")) != _where(card.get("network")):
            return False
        inside = [i for i in (card.get("networkIP"), card.get("ipv6Address"), *(a.get("externalIpv6") for a in card.get("ipv6AccessConfigs") or [])) if i]
        if rule.get("destinationRanges") and inside and not any(applies_to(rule["destinationRanges"], i) for i in inside):
            return False
        tags, robots = set((vm.get("tags") or {}).get("items") or []), {a.get("email") for a in vm.get("serviceAccounts") or []}
        if rule.get("targetTags"):
            return bool(tags & set(rule["targetTags"]))
        return bool(robots & set(rule["targetServiceAccounts"])) if rule.get("targetServiceAccounts") else True

    def _from_everywhere(self, public: list[str]) -> list[tuple[dict[str, Any], Rule]]:
        """The rules about traffic from the whole internet to addresses like these."""
        found = []
        for rule in self.compute("global/firewalls"):
            nobody = not any(rule.get(k) for k in ("sourceRanges", "sourceTags", "sourceServiceAccounts"))  # that means everyone
            sources = ["0.0.0.0/0"] if nobody else rule.get("sourceRanges") or []
            if rule.get("direction", "INGRESS") != "INGRESS" or rule.get("disabled") or not reaches_all(sources, public):
                continue
            for entry in rule.get("allowed") or rule.get("denied") or []:
                if str(entry.get("IPProtocol")).lower() in ("tcp", "all", "6"):
                    opened = [o for p in entry.get("ports") or [""] if (o := ports(p, ""))]
                    found.append((rule, Rule(rule.get("priority", 1000), bool(rule.get("allowed")), opened, f"The firewall rule {rule['name']}")))
        return found

    def servers(self) -> list[Server]:
        disks = {d.get("selfLink"): d for d in self.compute("aggregated/disks")}
        fresh = {
            s.get("sourceDisk") for s in self.compute("global/snapshots") if (made := when(s.get("creationTimestamp"))) and self.now - made < timedelta(days=14)
        }
        plans = {_where(p.get("selfLink")) for p in self.compute("aggregated/resourcePolicies") if p.get("snapshotSchedulePolicy") is not None}
        found = []
        for vm in self.compute("aggregated/instances"):
            public, opened, firewall = [], [], True
            for card in vm.get("networkInterfaces") or []:  # each card is in its own network, with its own rules
                mine = [a["natIP"] for a in card.get("accessConfigs") or [] if a.get("natIP")]
                mine += [a["externalIpv6"] for a in card.get("ipv6AccessConfigs") or [] if a.get("externalIpv6")]
                if mine and not _where(card.get("network")).startswith(self.project + "/"):
                    firewall = None  # a shared network. Its rules are in another project
                elif mine:
                    opened += summarise(let_in([r for raw, r in self._from_everywhere(mine) if self._guards(raw, vm, card)], odd_and_watched()))
                public += mine
            own = [d.get("source") for d in vm.get("disks") or [] if d.get("source")]
            boot = next((d for d in vm.get("disks") or [] if d.get("boot")), {})
            safe = [d in fresh or any(_where(p) in plans for p in disks[d].get("resourcePolicies") or []) if d in disks else None for d in own]
            state, zone = vm.get("status", ""), _last(vm.get("zone"))
            maker = [i.get("value") for i in (vm.get("metadata") or {}).get("items") or [] if i.get("key") == "created-by"]
            found.append(
                Server(
                    id=f"{zone}/{vm['name']}",
                    name=vm["name"],
                    where=zone,
                    running=state in ("RUNNING", "PROVISIONING", "STAGING", "REPAIRING"),
                    public=public,
                    firewall=firewall,
                    open=opened,
                    node="goog-gke-node" in (vm.get("labels") or {}) or any("instanceGroupManagers" in str(m) for m in maker),
                    backups=False if False in safe else None if None in safe or not safe else True,
                    backup_proof="At least one of its disks has no snapshot schedule and no recent snapshot",
                    protected=bool(vm.get("deletionProtection")),
                    system=system_from(" ".join([_last(disks.get(boot.get("source"), {}).get("sourceImage")), *map(_last, boot.get("licenses") or [])])),
                    trouble="Google is repairing the machine under it" if state == "REPAIRING" else "",
                )
            )
        return found

    def disks(self) -> list[Disk]:
        return [
            Disk(
                id=f"{_last(d.get('zone') or d.get('region'))}/{d['name']}",
                name=d["name"],
                gb=int(d.get("sizeGb") or 0),
                used=bool(d.get("users")),
                where=_last(d.get("zone") or d.get("region")),
                since=when(d.get("lastDetachTimestamp")),
            )
            for d in self.compute("aggregated/disks")
        ]

    def addresses(self) -> list[Address]:
        return [
            Address(id=a["name"], ip=a.get("address", "?"), used=a.get("status") != "RESERVED", where=_last(a.get("region")) or "global")
            for a in self.compute("aggregated/addresses")
            if a.get("addressType", "EXTERNAL") == "EXTERNAL"
        ]

    def certificates(self) -> list[Certificate]:
        found = []
        for c in self.compute("aggregated/sslCertificates"):
            own, managed = c.get("type") == "MANAGED", c.get("managed") or {}
            state = managed.get("status") or ""
            broken = [f"{name}: {s}" for name, s in (managed.get("domainStatus") or {}).items() if "FAILED" in str(s)]
            said = ", ".join(broken[:3]) or (state if "FAILED" in state else "")
            found.append(Certificate(id=c["name"], name=c["name"], ends=when(c.get("expireTime")), renews=own, trouble=f"Google says: {said}" if said else ""))
        return found

    def databases(self) -> list[Database]:
        found = []
        for db in self.pages("sqladmin", f"/v1/projects/{self.project}/instances", "items"):
            settings, copy = db.get("settings") or {}, db.get("instanceType") in ("READ_REPLICA_INSTANCE", "READ_POOL_INSTANCE")
            engine = (
                db.get("databaseVersion", "")
                .replace("POSTGRES_", "PostgreSQL ")
                .replace("MYSQL_", "MySQL ")
                .replace("SQLSERVER_", "SQL Server ")
                .replace("_", ".")
            )
            ends, says = engine_ends(engine)
            net = settings.get("ipConfiguration") or {}
            wide = [n for n in net.get("authorizedNetworks") or [] if reaches_all([n.get("value")])]
            encrypted = net.get("requireSsl") or net.get("sslMode") in ("ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED")
            state = db.get("state", "")
            found.append(
                Database(
                    id=db["name"],
                    name=db["name"],
                    engine=engine,
                    ends=ends,
                    ends_says=says,
                    where=db.get("region", ""),
                    everyone=bool(net.get("ipv4Enabled") and wide),
                    proof=f"Its authorized networks contain {wide[0]['value']}" if wide else "",
                    plain=bool(net.get("ipv4Enabled")) and not encrypted,
                    backups=copy or bool((settings.get("backupConfiguration") or {}).get("enabled")),
                    copies=2 if copy or settings.get("availabilityType") == "REGIONAL" else 1,
                    protected=copy or bool(settings.get("deletionProtectionEnabled")),
                    trouble=f"Its state is {state}" if state in ("FAILED", "SUSPENDED") else "",
                )
            )
        return found

    def buckets(self) -> list[Bucket]:
        found = []
        for b in self.pages("storage", "/storage/v1/b", "items", project=self.project, maxResults=500):
            name, everyone, proof, verb = b["name"], False, "", "read"
            if (b.get("iamConfiguration") or {}).get("publicAccessPrevention") != "enforced":
                try:
                    policy = self.read("storage", f"/storage/v1/b/{name}/iam")
                    wide = [r["role"] for r in policy.get("bindings") or [] if set(r.get("members") or []) & {"allUsers", "allAuthenticatedUsers"}]
                    everyone, proof = bool(wide), f"Everyone has the role {', '.join(w.removeprefix('roles/') for w in wide[:2])}"
                    verbs = {_VERBS.get(w, "read") for w in wide}
                    verb = "read" if "read" in verbs or not verbs else min(verbs, key=["put", "list the"].index)
                except Refused:
                    everyone = None  # type: ignore[assignment]
            keeps = int((b.get("softDeletePolicy") or {}).get("retentionDurationSeconds") or 0) > 0 or bool((b.get("versioning") or {}).get("enabled"))
            found.append(Bucket(id=name, name=name, everyone=everyone, proof=proof, verb=verb, keeps_deleted=keeps, where=str(b.get("location", "")).lower()))
        return found

    def troubles(self) -> list[tuple[str, str]]:
        try:
            off = not self.billing().get("billingEnabled")
        except Refused:
            return []  # the check of the budget reports this
        if off and (self.compute("aggregated/instances") or self.all("databases")):
            return [(f"the project {self.project}", "It has no working way to pay, so Google stops its servers and databases")]
        return []

    # Only Google has these

    def billing(self) -> dict[str, Any]:
        return self._memo.get("billing", lambda: self.read("cloudbilling", f"/v1/projects/{self.project}/billingInfo"))

    def programs(self) -> list[dict[str, Any]]:
        """Cloud Run services in every place."""
        return self._memo.get("programs", lambda: self.pages("run", f"/apis/serving.knative.dev/v1/namespaces/{self.project}/services", "items", limit=500))

    def policy(self) -> list[dict[str, Any]]:
        """Who has which role in the project."""
        path = f"/v1/projects/{self.project}:getIamPolicy"
        return self._memo.get("policy", lambda: self.read("cloudresourcemanager", path, {"options": {"requestedPolicyVersion": 3}}).get("bindings") or [])

    def strong_robots(self) -> dict[str, str]:
        """Service accounts that may do nearly everything -> their role."""
        found: dict[str, str] = {}
        for role in ("roles/editor", "roles/owner"):  # the stronger one is written last
            for binding in self.policy():
                if binding.get("role") == role:
                    found |= {m.split(":", 1)[1]: role.removeprefix("roles/") for m in binding.get("members") or [] if m.startswith("serviceAccount:")}
        return found

    def climbers(self) -> dict[str, list[str]]:
        """Service accounts that can get more rights than they were given -> how. Without those that may do nearly everything already."""
        roles: dict[str, set[str]] = {}
        for binding in self.policy():
            for member in binding.get("members") or []:
                if member.startswith("serviceAccount:") and not binding.get("condition"):
                    roles.setdefault(member.split(":", 1)[1], set()).add(binding["role"])
        found, strong = {}, self.strong_robots()
        for robot, has in roles.items():
            how = sorted({text for role, text in _MORE_RIGHTS.items() if role in has})
            if "roles/iam.serviceAccountUser" in has and (starts := sorted(has & _STARTS_PROGRAMS)):
                start = starts[0].removeprefix("roles/")
                how.append(f"It may start and replace programs, and let them run as every other service account (roles {start} and iam.serviceAccountUser)")
            if how and has & {"roles/secretmanager.secretAccessor", "roles/secretmanager.admin"}:
                how.append("It may read every secret in Secret Manager")
            if how and robot not in strong:
                found[robot] = how
        return found


GOOGLE = Registry()
Found = Iterator[Finding]


def _place(service: dict[str, Any]) -> str:
    return (service["metadata"].get("labels") or {}).get("cloud.googleapis.com/location", "global")


@GOOGLE.check("google.public-project", "security", "Project rights given to everyone", everywhere=False)
def public_project(ctx: Context) -> Found:
    for binding in ctx.cloud.policy():
        if wide := set(binding.get("members") or []) & {"allUsers", "allAuthenticatedUsers"}:
            yield ctx.finding(
                "google.public-project",
                "security",
                severity="critical",
                certainty="certain",
                title=f"Everyone has the role {binding['role']} on your project",
                resource=binding["role"],
                evidence=[f"The project's rights list {', '.join(sorted(wide))}"],
                why="Any person on the internet can use this right on the whole project.",
                fix="Remove this entry from the project's IAM page today.",
                undo="Give the role to named people instead.",
            )


@GOOGLE.check("google.strong-robot", "security", "Programs with nearly full control of the project", everywhere=False)
def strong_robots(ctx: Context) -> Found:
    for robot, role in ctx.cloud.strong_robots().items():
        if "@cloudservices.gserviceaccount.com" in robot or "@gcp-sa-" in robot:
            continue  # Google's own helpers need this
        default = robot.endswith(("-compute@developer.gserviceaccount.com", "@appspot.gserviceaccount.com"))
        yield ctx.finding(
            "google.strong-robot",
            "security",
            severity="high" if role == "owner" else "medium",
            certainty="certain",
            title=f"The service account {robot.split('@')[0]} can {'do everything' if role == 'owner' else 'change nearly everything'} in the project",
            resource=robot,
            evidence=[f"It has the role {role} on the whole project"] + (["Google gave it this role automatically"] if default else []),
            why="A program that is broken into gives the attacker the same power.",
            fix="Give it only the roles it needs. Google's IAM page shows which rights it never used.",
            undo=f"Give it the role {role} again.",
        )


@GOOGLE.check("google.old-key", "security", "Permanent keys of service accounts", everywhere=False)
def old_keys(ctx: Context) -> Found:
    cloud, strong = ctx.cloud, ctx.cloud.strong_robots()
    for robot in cloud.pages("iam", f"/v1/projects/{cloud.project}/serviceAccounts", "accounts", pageSize=100):
        if robot.get("disabled"):
            continue
        email = robot["email"]
        for key in cloud.read("iam", f"/v1/projects/{cloud.project}/serviceAccounts/{email}/keys", keyTypes="USER_MANAGED").get("keys") or []:
            made = when(key.get("validAfterTime"))
            if key.get("keyType") != "USER_MANAGED" or key.get("disabled") or not made or (days := (ctx.now - made).days) < 90:
                continue
            ends = when(key.get("validBeforeTime"))
            until = f"works until {ends:%Y-%m-%d}" if ends and ends.year < 9000 else "never ends"
            yield ctx.finding(
                "google.old-key",
                "security",
                severity="high" if email in strong else "medium",
                certainty="certain",
                title=f"A key of {email.split('@')[0]} is {days} days old and {until}",
                resource=f"{email} key {_last(key.get('name'))[:8]}",
                evidence=[f"Made on {made:%Y-%m-%d}"] + ([f"This account has the role {strong[email]} on the project"] if email in strong else []),
                why="A key file works for anyone who has a copy, from anywhere.",
                fix="Make a new key, change the programs that use it, then switch the old one off.",
                undo="A key that is switched off can be switched on again. A deleted one cannot.",
            )


@GOOGLE.check("google.open-key", "security", "API keys that open every service", everywhere=False)
def open_api_keys(ctx: Context) -> Found:
    for key in ctx.cloud.pages("apikeys", f"/v2/projects/{ctx.cloud.project}/locations/global/keys", "keys", pageSize=300):
        limits = key.get("restrictions") or {}
        if limits.get("apiTargets"):
            continue
        from_where = any(limits.get(k) for k in ("browserKeyRestrictions", "serverKeyRestrictions", "androidKeyRestrictions", "iosKeyRestrictions"))
        name = key.get("displayName") or key.get("uid") or "without a name"
        yield ctx.finding(
            "google.open-key",
            "security",
            severity="medium" if from_where else "high",
            certainty="certain",
            title=f"The API key {name} works for every service",
            resource=str(key.get("uid") or name),
            evidence=["It is not limited to certain Google services"]
            + ([] if from_where else ["It is not limited to your website, app or server address either"]),
            why="API keys often end up in websites and public code. Whoever finds this one can use every service that is on, and you pay the bill.",
            fix="In APIs & Services, Credentials: choose the services this key is for, and where it may be used from.",
            undo="Remove the limits again.",
        )


@GOOGLE.check("google.strong-server", "security", "Servers that hold the keys to the whole project", everywhere=False)
def strong_servers(ctx: Context) -> Found:
    cloud, strong = ctx.cloud, ctx.cloud.strong_robots()
    for vm in cloud.compute("aggregated/instances"):
        for robot in vm.get("serviceAccounts") or []:
            if robot.get("email") in strong and any(str(s).endswith("/auth/cloud-platform") for s in robot.get("scopes") or []):
                yield ctx.finding(
                    "google.strong-server",
                    "security",
                    severity="medium",
                    certainty="certain",
                    region=_last(vm.get("zone")),
                    title=f"Whoever gets into {vm['name']} controls the whole project",
                    resource=f"{_last(vm.get('zone'))}/{vm['name']}",
                    evidence=[f"It runs as {robot['email']}, which has the role {strong[robot['email']]}", "It may use every Google service"],
                    why="Any program on the server can ask for these rights, without a password.",
                    fix="Make a service account with only the rights this server needs. Stop the server, change the account, and start it again.",
                    undo="Stop the server and choose the old account again.",
                )


@GOOGLE.check("google.strong-app", "security", "Apps that can get more rights than they were given", everywhere=False)
def strong_apps(ctx: Context) -> Found:
    cloud, climbers, runs = ctx.cloud, ctx.cloud.climbers(), {}
    for service in cloud.programs():
        robot = service["spec"]["template"]["spec"].get("serviceAccountName") or f"{service['metadata']['namespace']}-compute@developer.gserviceaccount.com"
        runs.setdefault(robot, set()).add(service["metadata"]["name"])
    for vm in cloud.compute("aggregated/instances"):
        for robot in vm.get("serviceAccounts") or []:
            if any(str(s).endswith("/auth/cloud-platform") for s in robot.get("scopes") or []):
                runs.setdefault(robot.get("email"), set()).add(vm["name"])
    for robot, how in climbers.items():
        if names := sorted(runs.get(robot, ())):
            yield ctx.finding(
                "google.strong-app",
                "security",
                severity="medium",
                certainty="certain",
                title=f"{names[0]}{f' and {len(names) - 1} more' if len(names) > 1 else ''} can get more rights than an app needs",
                resource=robot,
                evidence=[f"{', '.join(names[:6])} {'runs' if len(names) == 1 else 'run'} as {robot}", *how],
                why="Whoever breaks into the app gets these rights too, and can go on to the rest of the project.",
                fix="Make a service account for the app with only the rights it uses. Keep the rights to start programs for the account that builds the app.",
                undo="Let the app run as the old account again.",
            )


@GOOGLE.check("google.secret-in-settings", "security", "Passwords and keys written into Cloud Run settings", everywhere=False)
def run_secrets(ctx: Context) -> Found:
    for service in ctx.cloud.programs():
        name, boxes = service["metadata"]["name"], service["spec"]["template"]["spec"].get("containers") or []
        many, proof = settings_with_secrets((e.get("name", ""), e.get("value") or "") for box in boxes for e in box.get("env") or [])
        if many:
            sure = " holds " in proof[0]
            yield ctx.finding(
                "google.secret-in-settings",
                "security",
                severity="high" if sure else "medium",
                certainty="certain" if sure else "likely",
                title=f"{name} keeps {many} secret{'s' if many > 1 else ''} in plain settings",
                resource=name,
                region=_place(service),
                evidence=[*proof, "OORTIA did not store or show the values"],
                why="Everyone who can view the service can read them.",
                fix=replace_them(proof, "Secret Manager"),
                undo="Put the setting back.",
            )


@GOOGLE.check("google.no-budget", "cost", "A warning before the bill gets high", everywhere=False)
def no_budget(ctx: Context) -> Found:
    cloud = ctx.cloud
    info = cloud.billing()
    if not info.get("billingEnabled") or not info.get("billingAccountName"):
        return  # nothing can be charged
    try:
        budgets = cloud.read("billingbudgets", f"/v1/{info['billingAccountName']}/budgets").get("budgets")
    except Refused as error:
        reason = "Google's budget service is off in this project." if error.code == "SERVICE_DISABLED" else explain(error).reason
        raise Skip(reason, "Look in the console under Billing, Budgets & alerts.") from None
    if not budgets:
        yield ctx.finding(
            "google.no-budget",
            "cost",
            severity="medium",
            certainty="certain",
            title="Nothing warns you when the bill gets high",
            resource=info["billingAccountName"],
            evidence=["This project can be charged", "The billing account has no budget"],
            why="A stolen key or a forgotten server can cost a lot before the monthly bill arrives.",
            fix="In Billing, Budgets & alerts: set an amount and get a mail at 50% and 90%. A budget warns you, and does not stop the spending.",
            undo="Delete the budget.",
        )


@GOOGLE.check("google.failed-service", "deployments", "Cloud Run services that do not start", everywhere=False)
def failed_services(ctx: Context) -> Found:
    for service in ctx.cloud.programs():
        name = service["metadata"]["name"]
        ready = next((c for c in (service.get("status") or {}).get("conditions") or [] if c.get("type") == "Ready"), {})
        if ready.get("status") == "False":
            yield ctx.finding(
                "google.failed-service",
                "deployments",
                severity="high",
                certainty="certain",
                title=f"The last change to {name} failed",
                resource=name,
                region=_place(service),
                evidence=[f"Google says: {ready.get('message') or ready.get('reason') or 'not ready'}"],
                why="The service still runs the old version, or does not run at all.",
                fix="Read the log of the newest revision and look for the first error.",
                undo="Send the traffic back to the last revision that worked.",
            )


@GOOGLE.check("google.waiting-rule", "security", "Open firewall rules that wait for your next server", everywhere=False)
def waiting_rules(ctx: Context) -> Found:
    cloud, waiting = ctx.cloud, []
    cards = [(vm, card) for vm in cloud.compute("aggregated/instances") for card in vm.get("networkInterfaces") or []]
    for raw, rule in cloud._from_everywhere([]):
        risky = {22: "SSH"} | WATCHED
        hit = [n for p, n in sorted(risky.items()) if any(o.first <= p <= o.last for o in rule.ports)]
        if rule.lets_in and hit and not any(cloud._guards(raw, vm, card) for vm, card in cards):
            waiting.append(f"{rule.name} lets everyone reach {', '.join(hit[:3])}" + (f" and {len(hit) - 3} more" if len(hit) > 3 else ""))
    if waiting:
        yield ctx.finding(
            "google.waiting-rule",
            "security",
            severity="low",
            certainty="certain",
            resource="firewall rules",
            title=f"{len(waiting)} open firewall rule{' waits' if len(waiting) == 1 else 's wait'} for your next server",
            evidence=sorted(waiting)[:6],
            why="No server uses them now. A server you make later is open to everyone from its first minute. Google makes some of these rules by itself.",
            fix="Delete the rules you do not need, or allow only your own addresses.",
            undo="Add the rule again. Write it down before you delete it.",
        )


Google.more = GOOGLE
