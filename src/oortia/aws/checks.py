"""The AWS checks. Each one asks a narrow question and only reports what it can prove.

Rules for a check:
  - Say what was seen (evidence), why it matters, the fix and how to undo the fix.
  - Lower the certainty, or stay quiet, when there is an innocent explanation.
  - If one item cannot be read, note the gap and carry on. Never treat "could not read" as "fine".
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from botocore.exceptions import ClientError

from ..models import Finding
from ..redact import mask_key, replace_them, settings_with_secrets
from ..scan import Registry, days_between
from .prices import NOTE, PUBLIC_IP_MONTH, RUNTIME_ENDS, disk_month

AWS = Registry()
Found = Iterator[Finding]

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
EVERYONE = {"0.0.0.0/0", "::/0"}
DATABASE_PORTS = {
    1433: "SQL Server", 1521: "Oracle", 2379: "etcd", 3306: "MySQL", 5432: "PostgreSQL", 5984: "CouchDB",
    6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}  # fmt: skip
LOGIN_PORTS = {22: "SSH", 23: "Telnet", 2375: "Docker", 3389: "Remote Desktop", 5900: "VNC", 5985: "Windows remote management"}


def code(error: ClientError) -> str:
    return error.response.get("Error", {}).get("Code", "")


def tag(item: dict[str, Any], key: str, field: str = "Tags") -> str:
    return next((t["Value"] for t in item.get(field) or [] if t.get("Key") == key), "")


def named(item: dict[str, Any], id: str) -> str:
    name = tag(item, "Name")
    return f"{id} ({name})" if name else id


# --- Security ---------------------------------------------------------------------------------


@AWS.check("aws.root-no-mfa", "security", "Two-step login on the root account", everywhere=False)
def root_mfa(ctx) -> Found:
    summary = ctx.call("iam", "get_account_summary", region="us-east-1")["SummaryMap"]
    # Accounts managed by an organisation can have no root password at all, which is fine.
    if summary.get("AccountMFAEnabled") == 0 and summary.get("AccountPasswordPresent", 1) != 0:
        yield ctx.finding(
            "aws.root-no-mfa", "security", severity="critical", certainty="certain",
            title="The root account has no two-step login", resource="root",
            evidence=["AWS reports AccountMFAEnabled = 0"],
            why="Anyone who gets this one password owns the whole AWS account, including billing and backups.",
            fix="Sign in as root and add a passkey or authenticator app under Security credentials.",
            undo="The device can be removed on the same page.",
        )  # fmt: skip


@AWS.check("aws.root-keys", "security", "Access keys on the root account", everywhere=False)
def root_keys(ctx) -> Found:
    summary = ctx.call("iam", "get_account_summary", region="us-east-1")["SummaryMap"]
    if summary.get("AccountAccessKeysPresent", 0) > 0:
        yield ctx.finding(
            "aws.root-keys", "security", severity="critical", certainty="certain",
            title="The root account has an access key", resource="root",
            evidence=["AWS reports AccountAccessKeysPresent = 1 or more"],
            why="A leaked root key gives full control, and no permission can limit it.",
            fix="Move anything that uses the key to a role. Then deactivate the key, wait a week, and delete it.",
            undo="A deactivated key can be activated again. A deleted key cannot.",
        )  # fmt: skip


@AWS.check("aws.user-no-mfa", "security", "Two-step login for people who use the AWS website", everywhere=False)
def user_mfa(ctx) -> Found:
    for user in ctx.list("iam", "list_users", "Users", region="us-east-1"):
        name = user["UserName"]
        try:
            ctx.call("iam", "get_login_profile", region="us-east-1", UserName=name)
        except ClientError as error:
            if code(error) == "NoSuchEntity":  # no password, so no website login to protect
                continue
            ctx.gap("security", f"Website login of user {name}", error)
            continue
        if not ctx.list("iam", "list_mfa_devices", "MFADevices", region="us-east-1", UserName=name):
            yield ctx.finding(
                "aws.user-no-mfa", "security", severity="high", certainty="certain",
                title=f"User {name} can sign in with only a password", resource=user["Arn"],
                evidence=["The user has a website password", "No two-step device is registered"],
                why="One guessed or reused password is enough to get in as this person.",
                fix="Ask the person to add a passkey or authenticator app, or move them to IAM Identity Center.",
                undo="The device can be removed in IAM.",
            )  # fmt: skip


@AWS.check("aws.old-key", "security", "Old or unused access keys", everywhere=False)
def old_keys(ctx) -> Found:
    for user in ctx.list("iam", "list_users", "Users", region="us-east-1"):
        for key in ctx.list("iam", "list_access_keys", "AccessKeyMetadata", region="us-east-1", UserName=user["UserName"]):
            age = days_between(key["CreateDate"], ctx.now)
            if key["Status"] != "Active" or age < 90:
                continue
            used = ctx.call("iam", "get_access_key_last_used", region="us-east-1", AccessKeyId=key["AccessKeyId"])
            last = used.get("AccessKeyLastUsed", {}).get("LastUsedDate")
            idle = days_between(last, ctx.now) if last else None
            unused = idle is None or idle >= 90
            shown = mask_key(key["AccessKeyId"])
            yield ctx.finding(
                "aws.old-key", "security", severity="medium", certainty="certain",
                title=f"User {user['UserName']} has {'an unused' if unused else 'an old'} access key",
                resource=f"{user['Arn']}/{shown}",
                evidence=[f"Key {shown} is {age} days old", f"Last used {idle} days ago" if last else "Never used"],
                why="Permanent keys leak through laptops, chats and code. The longer one lives, the likelier that is.",
                fix="Deactivate it, wait a week to see that nothing breaks, then delete it."
                if unused else "Create a new key, move its users over, then deactivate this one. A role is better still.",
                undo="A deactivated key can be activated again. A deleted key cannot.",
                commands=[f"aws iam update-access-key --user-name {user['UserName']} --access-key-id <the key ID> --status Inactive"],
            )  # fmt: skip


@AWS.check("aws.admin-key", "security", "Permanent keys with full control", everywhere=False)
def admin_keys(ctx) -> Found:
    for user in ctx.list("iam", "list_users", "Users", region="us-east-1"):
        name = user["UserName"]
        keys = ctx.list("iam", "list_access_keys", "AccessKeyMetadata", region="us-east-1", UserName=name)
        active = [mask_key(k["AccessKeyId"]) for k in keys if k["Status"] == "Active"]
        if not active:
            continue
        attached = ctx.list("iam", "list_attached_user_policies", "AttachedPolicies", region="us-east-1", UserName=name)
        source = "directly" if any(p["PolicyArn"] == ADMIN for p in attached) else ""
        if not source:
            for group in ctx.list("iam", "list_groups_for_user", "Groups", region="us-east-1", UserName=name):
                rules = ctx.list(
                    "iam", "list_attached_group_policies", "AttachedPolicies", region="us-east-1", GroupName=group["GroupName"]
                )
                if any(p["PolicyArn"] == ADMIN for p in rules):
                    source = f"through the group {group['GroupName']}"
                    break
        if source:
            yield ctx.finding(
                "aws.admin-key", "security", severity="high", certainty="certain",
                title=f"User {name} has a permanent key with full control", resource=user["Arn"],
                evidence=[f"AdministratorAccess is attached {source}", f"Active keys: {', '.join(active)}"],
                why="Whoever holds this key, including an AI agent on the same computer, can delete everything.",
                fix="Give the user only the permissions it needs, or replace the key with a short-lived login.",
                undo="Attach the policy again.",
            )  # fmt: skip


def _buckets(ctx) -> list[dict[str, Any]]:
    # AWS only says which region a bucket is in when the request sets a page size.
    return ctx.list("s3", "list_buckets", "Buckets", region=ctx.home, MaxBuckets=1000)


@AWS.check("aws.public-bucket", "security", "S3 buckets open to the internet", everywhere=False)
def public_buckets(ctx) -> Found:
    account_block = {}
    try:
        account_block = ctx.call("s3control", "get_public_access_block", region=ctx.home, AccountId=ctx.account)
    except ClientError as error:
        if code(error) != "NoSuchPublicAccessBlockConfiguration":
            ctx.gap("security", "The account-wide S3 public access setting", error)
    whole = account_block.get("PublicAccessBlockConfiguration", {})
    for bucket in _buckets(ctx):
        name, region = bucket["Name"], bucket.get("BucketRegion") or ctx.home
        own: dict[str, Any] = {}
        policy_public, grants = False, []
        try:
            try:
                own = ctx.call("s3", "get_public_access_block", region=region, Bucket=name)["PublicAccessBlockConfiguration"]
            except ClientError as error:
                if code(error) != "NoSuchPublicAccessBlockConfiguration":
                    raise
            try:
                status = ctx.call("s3", "get_bucket_policy_status", region=region, Bucket=name)
                policy_public = status.get("PolicyStatus", {}).get("IsPublic", False)
            except ClientError as error:
                if code(error) != "NoSuchBucketPolicy":
                    raise
            grants = ctx.call("s3", "get_bucket_acl", region=region, Bucket=name).get("Grants", [])
        except ClientError as error:
            ctx.gap("security", f"Whether bucket {name} is public", error, region)
            continue
        blocked = {s for s in ("IgnorePublicAcls", "RestrictPublicBuckets") if whole.get(s) or own.get(s)}
        opened = {
            g["Permission"]
            for g in grants
            if g.get("Grantee", {}).get("URI", "").endswith(("/global/AllUsers", "/global/AuthenticatedUsers"))
        }
        by_list = bool(opened) and "IgnorePublicAcls" not in blocked
        by_policy = policy_public and "RestrictPublicBuckets" not in blocked
        if not (by_list or by_policy):
            continue
        writable = by_list and bool(opened & {"WRITE", "WRITE_ACP", "FULL_CONTROL"})
        evidence = []
        if by_policy:
            evidence.append("AWS reports the bucket policy as public")
        if by_list:
            evidence.append(f"The access list gives everyone: {', '.join(sorted(opened))}")
        evidence.append("Block Public Access does not stop it")
        yield ctx.finding(
            "aws.public-bucket", "security", severity="critical" if writable else "high", certainty="certain",
            title=f"Anyone on the internet can {'change' if writable else 'reach'} the bucket {name}",
            resource=f"arn:aws:s3:::{name}", region=region, evidence=evidence,
            why="Files meant to be private can be found and copied. This is normal only for a public website.",
            fix="If this is not a public website, turn on Block Public Access for the bucket.",
            undo="Turn Block Public Access off again.",
            commands=[
                f"aws s3api put-public-access-block --bucket {name} --public-access-block-configuration "
                "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
            ],
        )  # fmt: skip


def _open_ports(group: dict[str, Any]) -> tuple[bool, dict[int, str]]:
    """(every port is open, the risky ports that are open) to the whole internet."""
    everything, ports = False, {}
    for rule in group.get("IpPermissions", []):
        sources = {r.get("CidrIp") for r in rule.get("IpRanges", [])} | {r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])}
        if not sources & EVERYONE:
            continue
        if rule.get("IpProtocol") == "-1":
            everything = True
            continue
        if rule.get("IpProtocol") not in ("tcp", "6"):
            continue
        low, high = rule.get("FromPort", 0), rule.get("ToPort", 65535)
        if low <= 0 and high >= 65535:
            everything = True
        ports.update({p: n for p, n in (DATABASE_PORTS | LOGIN_PORTS).items() if low <= p <= high})
    return everything, ports


@AWS.check("aws.open-port", "security", "Database and login ports open to the internet")
def open_ports(ctx) -> Found:
    cards = ctx.list("ec2", "describe_network_interfaces", "NetworkInterfaces")
    for group in ctx.list("ec2", "describe_security_groups", "SecurityGroups"):
        everything, ports = _open_ports(group)
        if not (everything or ports):
            continue
        using = [c for c in cards if any(g["GroupId"] == group["GroupId"] for g in c.get("Groups", []))]
        if not using:
            continue  # a rule attached to nothing exposes nothing
        public = [c for c in using if c.get("Association", {}).get("PublicIp")]
        what = "every port" if everything else ", ".join(f"{n} ({p})" for p, n in sorted(ports.items()))
        worst = everything or bool(set(ports) & set(DATABASE_PORTS))
        yield ctx.finding(
            "aws.open-port", "security",
            severity=("critical" if worst else "high") if public else "medium",
            certainty="certain" if public else "likely",
            title=f"{what[0].upper() + what[1:]} open to the whole internet", resource=f"{group['GroupId']} ({group['GroupName']})",
            evidence=[
                f"Security group {group['GroupId']} allows {what} from 0.0.0.0/0 or ::/0",
                f"{len(using)} network connection(s) use it, {len(public)} with a public address"
                + (f": {', '.join(c['Association']['PublicIp'] for c in public[:3])}" if public else ""),
            ],
            why="Automated attackers try these ports on every address, all day."
            if public else "Nothing with a public address uses it now, but one added later would be exposed at once.",
            fix="Allow only your own addresses. For logins, AWS Session Manager needs no open port at all.",
            undo="Add the old rule back. Note it down before you remove it.",
        )  # fmt: skip


@AWS.check("aws.public-database", "security", "Databases with a public address")
def public_databases(ctx) -> Found:
    databases = [d for d in ctx.list("rds", "describe_db_instances", "DBInstances") if d.get("PubliclyAccessible")]
    if not databases:
        return
    groups = {g["GroupId"]: g for g in ctx.list("ec2", "describe_security_groups", "SecurityGroups")}
    for db in databases:
        port = (db.get("Endpoint") or {}).get("Port") or 0
        reachable = []
        for ref in db.get("VpcSecurityGroups", []):
            rules = groups.get(ref["VpcSecurityGroupId"], {}).get("IpPermissions", [])
            for rule in rules:
                sources = {r.get("CidrIp") for r in rule.get("IpRanges", [])} | {r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])}
                if sources & EVERYONE and (rule.get("IpProtocol") == "-1" or rule.get("FromPort", 0) <= port <= rule.get("ToPort", 65535)):
                    reachable.append(ref["VpcSecurityGroupId"])
        name = db["DBInstanceIdentifier"]
        yield ctx.finding(
            "aws.public-database", "security", severity="critical" if reachable else "medium",
            certainty="certain" if reachable else "likely",
            title=f"Database {name} can be reached from the internet" if reachable else f"Database {name} has a public address",
            resource=db["DBInstanceArn"],
            evidence=["The database setting PubliclyAccessible is on"]
            + ([f"Security group {reachable[0]} lets every address connect to port {port}"] if reachable
               else ["Its security groups do not let everyone in today"]),
            why="Only the database password stands between the internet and your data."
            if reachable else "One loose firewall rule would put the database on the internet.",
            fix="Turn off public access, and connect through your private network or Session Manager.",
            undo="Turn public access back on.",
            commands=[f"aws rds modify-db-instance --region {ctx.region} --db-instance-identifier {name} --no-publicly-accessible"],
        )  # fmt: skip


@AWS.check("aws.database-not-encrypted", "security", "Databases stored without encryption")
def unencrypted_databases(ctx) -> Found:
    for db in ctx.list("rds", "describe_db_instances", "DBInstances"):
        if db.get("StorageEncrypted") is False:
            name = db["DBInstanceIdentifier"]
            yield ctx.finding(
                "aws.database-not-encrypted", "security", severity="medium", certainty="certain",
                title=f"Database {name} is stored without encryption", resource=db["DBInstanceArn"],
                evidence=["The database setting StorageEncrypted is off"],
                why="Its snapshots are also unencrypted, so a shared or leaked copy can be read by anyone.",
                fix="Encryption cannot be switched on in place. Copy a snapshot with encryption, restore it, then switch over.",
                undo="Keep the old database until the new one has run well for a week.",
            )  # fmt: skip


@AWS.check("aws.no-audit-log", "security", "A record of every action in the account", everywhere=False)
def audit_log(ctx) -> Found:
    trails = ctx.call("cloudtrail", "describe_trails", region=ctx.home).get("trailList", [])
    states = []
    for trail in trails:
        status = ctx.call("cloudtrail", "get_trail_status", region=trail.get("HomeRegion") or ctx.home, Name=trail["TrailARN"])
        states.append((trail["Name"], trail.get("IsMultiRegionTrail", False), status.get("IsLogging", False)))
    if any(multi and logging for _, multi, logging in states):
        return
    yield ctx.finding(
        "aws.no-audit-log", "security", severity="medium", certainty="certain",
        title="No full record is kept of who did what", resource="cloudtrail",
        evidence=[f"Trail {n}: {'all regions' if m else 'one region'}, {'logging' if on else 'stopped'}" for n, m, on in states]
        or ["CloudTrail has no trail"],
        why="After a break-in or a mistake, AWS's own history covers 90 days and can miss activity you need.",
        fix="Create one CloudTrail trail for all regions, stored in a bucket that few people can touch.",
        undo="Stop and delete the trail.",
    )  # fmt: skip


@AWS.check("aws.old-metadata", "security", "Servers that give out their login too easily")
def old_metadata(ctx) -> Found:
    for server in _servers(ctx):
        options = server.get("MetadataOptions", {})
        if (
            server["State"]["Name"] == "running"
            and options.get("HttpTokens") == "optional"
            and options.get("HttpEndpoint") != "disabled"
        ):
            role = bool(server.get("IamInstanceProfile"))
            id = server["InstanceId"]
            yield ctx.finding(
                "aws.old-metadata", "security", severity="medium" if role else "low", certainty="certain",
                title=f"Server {named(server, id)} still allows the old login service", resource=id,
                evidence=["HttpTokens is 'optional', so version 1 of the metadata service answers",
                          "The server has an AWS role" if role else "The server has no AWS role today"],
                why="A common website bug can be used to read the server's AWS login through version 1.",
                fix="Require version 2. Check first that old software on the server does not need version 1.",
                undo="Set HttpTokens back to optional.",
                commands=[f"aws ec2 modify-instance-metadata-options --region {ctx.region} --instance-id {id} --http-tokens required"],
            )  # fmt: skip


@AWS.check("aws.secret-in-settings", "security", "Passwords and keys written into Lambda settings")
def lambda_secrets(ctx) -> Found:
    for fn in ctx.list("lambda", "list_functions", "Functions"):
        many, proof = settings_with_secrets(((fn.get("Environment") or {}).get("Variables") or {}).items())
        if many:
            sure = " holds " in proof[0]
            yield ctx.finding(
                "aws.secret-in-settings", "security", severity="high" if sure else "medium",
                certainty="certain" if sure else "likely",
                title=f"Function {fn['FunctionName']} keeps {many} secret{'s' if many > 1 else ''} in plain settings", resource=fn["FunctionArn"],
                evidence=[*proof, "OORTIA did not store or show the values"],
                why="Everyone who can view the function can read them, and so can this scan.",
                fix=replace_them(proof, "Secrets Manager or Parameter Store"),
                undo="Put the setting back.",
            )  # fmt: skip


# --- Backups ----------------------------------------------------------------------------------


def _own_databases(ctx) -> list[dict[str, Any]]:
    """Databases that manage their own backups: not Aurora (the cluster does it), not read copies."""
    return [
        d for d in ctx.list("rds", "describe_db_instances", "DBInstances")
        if not d.get("DBClusterIdentifier") and not d.get("ReadReplicaSourceDBInstanceIdentifier")
    ]  # fmt: skip


@AWS.check("aws.database-no-backup", "backups", "Databases without automatic backups")
def database_backups(ctx) -> Found:
    for db in _own_databases(ctx):
        if db.get("BackupRetentionPeriod", 0) == 0:
            name = db["DBInstanceIdentifier"]
            yield ctx.finding(
                "aws.database-no-backup", "backups", severity="critical", certainty="certain",
                title=f"Database {name} has no automatic backups", resource=db["DBInstanceArn"],
                evidence=["The database setting BackupRetentionPeriod is 0 days"],
                why="If it breaks or someone deletes the wrong table, the data may be gone for good.",
                fix="Turn on automatic backups and keep at least 7 days. On most databases this causes a short restart.",
                undo="Set the number of days back to 0.",
                commands=[f"aws rds modify-db-instance --region {ctx.region} --db-instance-identifier {name} --backup-retention-period 7"],
            )  # fmt: skip


@AWS.check("aws.database-deletable", "backups", "Databases that one command can delete")
def deletion_protection(ctx) -> Found:
    for db in _own_databases(ctx):
        if db.get("DeletionProtection") is False:
            name = db["DBInstanceIdentifier"]
            yield ctx.finding(
                "aws.database-deletable", "backups", severity="medium", certainty="certain",
                title=f"One command can delete the database {name}", resource=db["DBInstanceArn"],
                evidence=["The database setting DeletionProtection is off"],
                why="A script, a tired person or an AI agent can remove it by mistake. Protection costs nothing.",
                fix="Turn on deletion protection. It needs no restart.",
                undo="Turn it off again.",
                commands=[f"aws rds modify-db-instance --region {ctx.region} --db-instance-identifier {name} --deletion-protection --apply-immediately"],
            )  # fmt: skip


@AWS.check("aws.table-no-backup", "backups", "DynamoDB tables without continuous backup")
def table_backups(ctx) -> Found:
    for table in ctx.list("dynamodb", "list_tables", "TableNames"):
        try:
            answer = ctx.call("dynamodb", "describe_continuous_backups", TableName=table)
        except ClientError as error:
            ctx.gap("backups", f"Backups of table {table}", error)
            continue
        state = answer["ContinuousBackupsDescription"].get("PointInTimeRecoveryDescription", {})
        if state.get("PointInTimeRecoveryStatus") != "ENABLED":
            yield ctx.finding(
                "aws.table-no-backup", "backups", severity="medium", certainty="likely",
                title=f"Table {table} has no continuous backup",
                resource=f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{table}",
                evidence=["Point-in-time recovery is off", "OORTIA did not check for backups made in other ways"],
                why="A bad write or delete cannot be rolled back to the minute before it happened.",
                fix="Turn on point-in-time recovery. It is charged by table size.",
                undo="Turn it off again.",
                commands=[
                    f"aws dynamodb update-continuous-backups --region {ctx.region} --table-name {table} "
                    "--point-in-time-recovery-specification PointInTimeRecoveryEnabled=true"
                ],
            )  # fmt: skip


@AWS.check("aws.disk-no-snapshot", "backups", "Server disks without a recent copy")
def disk_snapshots(ctx) -> Found:
    replaceable = {s["InstanceId"] for s in _servers(ctx) if tag(s, "aws:autoscaling:groupName")}
    disks = [
        v for v in ctx.list("ec2", "describe_volumes", "Volumes")
        if v.get("State") == "in-use" and days_between(v["CreateTime"], ctx.now) >= 7
        and not any(a.get("InstanceId") in replaceable for a in v.get("Attachments", []))
    ]  # fmt: skip
    if not disks:
        return
    newest: dict[str, datetime] = {}
    for snap in ctx.list("ec2", "describe_snapshots", "Snapshots", OwnerIds=["self"]):
        if snap.get("State") == "completed":
            newest[snap["VolumeId"]] = max(snap["StartTime"], newest.get(snap["VolumeId"], snap["StartTime"]))
    for disk in disks:
        last = newest.get(disk["VolumeId"])
        if last and days_between(last, ctx.now) <= 30:
            continue
        server = next((a.get("InstanceId") for a in disk.get("Attachments", [])), "")
        yield ctx.finding(
            "aws.disk-no-snapshot", "backups", severity="medium", certainty="likely",
            title=f"Disk {named(disk, disk['VolumeId'])} has no recent copy", resource=disk["VolumeId"],
            evidence=[f"{disk['Size']} GB disk on {server}",
                      f"Last snapshot was {days_between(last, ctx.now)} days ago" if last else "No snapshot exists"],
            why="If the disk fails or is wiped, anything stored only there is lost. Ignore this if the server can be rebuilt.",
            fix="Set up AWS Backup or a snapshot schedule for this disk.",
            undo="Delete the schedule.",
        )  # fmt: skip


@AWS.check("aws.bucket-no-versions", "backups", "S3 buckets that cannot recover deleted files", everywhere=False)
def bucket_versions(ctx) -> Found:
    for bucket in _buckets(ctx):
        name, region = bucket["Name"], bucket.get("BucketRegion") or ctx.home
        try:
            status = ctx.call("s3", "get_bucket_versioning", region=region, Bucket=name).get("Status")
        except ClientError as error:
            ctx.gap("backups", f"Versioning of bucket {name}", error, region)
            continue
        if status != "Enabled":
            yield ctx.finding(
                "aws.bucket-no-versions", "backups", severity="low", certainty="certain",
                title=f"Deleted files in bucket {name} cannot be recovered", resource=f"arn:aws:s3:::{name}", region=region,
                evidence=[f"Versioning is {status or 'off'}"],
                why="A deleted or overwritten file is gone at once.",
                fix="Turn on versioning, with a rule that removes old versions after a while to limit the cost.",
                undo="Versioning can be paused, but not removed.",
                commands=[f"aws s3api put-bucket-versioning --bucket {name} --versioning-configuration Status=Enabled"],
            )  # fmt: skip


# --- Reliability ------------------------------------------------------------------------------


@AWS.check("aws.database-one-zone", "reliability", "Databases that run in one data centre")
def one_zone(ctx) -> Found:
    for db in _own_databases(ctx):
        if db.get("MultiAZ") is False:
            name = db["DBInstanceIdentifier"]
            yield ctx.finding(
                "aws.database-one-zone", "reliability", severity="low", certainty="certain",
                title=f"Database {name} runs in a single data centre", resource=db["DBInstanceArn"],
                evidence=["The database setting MultiAZ is off", f"It runs in {db.get('AvailabilityZone', 'one zone')}"],
                why="If that data centre has trouble, the database is down until AWS or you restore it. Fine for testing.",
                fix="For a live service, turn on Multi-AZ. It roughly doubles the database's cost.",
                undo="Turn Multi-AZ off again.",
            )  # fmt: skip


@AWS.check("aws.unhealthy-targets", "reliability", "Load balancers sending traffic to broken servers")
def unhealthy_targets(ctx) -> Found:
    for group in ctx.list("elbv2", "describe_target_groups", "TargetGroups"):
        if not group.get("LoadBalancerArns"):
            continue
        health = ctx.call("elbv2", "describe_target_health", TargetGroupArn=group["TargetGroupArn"]).get("TargetHealthDescriptions", [])
        states = [h["TargetHealth"] for h in health]
        broken = [s for s in states if s.get("State") == "unhealthy"]
        if not broken:
            continue
        nothing_left = not any(s.get("State") in ("healthy", "initial", "unused") for s in states)
        reasons = sorted({s.get("Reason", "unknown") for s in broken})
        yield ctx.finding(
            "aws.unhealthy-targets", "reliability", severity="critical" if nothing_left else "high", certainty="certain",
            title=f"No healthy server behind {group['TargetGroupName']}" if nothing_left
            else f"{len(broken)} of {len(states)} servers behind {group['TargetGroupName']} are failing",
            resource=group["TargetGroupArn"],
            evidence=[f"{len(broken)} of {len(states)} targets are unhealthy", f"Reason given by AWS: {', '.join(reasons)}"],
            why="Visitors are probably seeing errors now." if nothing_left else "The remaining servers carry all the traffic.",
            fix="Look at what changed last on these servers, and undo that first.",
            undo="Nothing to undo: this step only looks.",
        )  # fmt: skip


# --- Performance ------------------------------------------------------------------------------


@AWS.check("aws.database-nearly-full", "performance", "Databases running out of space")
def database_space(ctx) -> Found:
    for db in ctx.list("rds", "describe_db_instances", "DBInstances"):
        if db.get("DBClusterIdentifier") or not db.get("AllocatedStorage") or db.get("DBInstanceStatus") != "available":
            continue
        name = db["DBInstanceIdentifier"]
        points = ctx.call(
            "cloudwatch", "get_metric_statistics", Namespace="AWS/RDS", MetricName="FreeStorageSpace",
            Dimensions=[{"Name": "DBInstanceIdentifier", "Value": name}],
            StartTime=ctx.now - timedelta(hours=3), EndTime=ctx.now, Period=900, Statistics=["Minimum"],
        ).get("Datapoints", [])  # fmt: skip
        if not points:
            continue
        free = max(points, key=lambda p: p["Timestamp"])["Minimum"] / 1024**3
        share = free / db["AllocatedStorage"]
        if share >= 0.10:
            continue
        grows = (db.get("MaxAllocatedStorage") or 0) > db["AllocatedStorage"]
        yield ctx.finding(
            "aws.database-nearly-full", "performance", severity="low" if grows else "high", certainty="certain",
            title=f"Database {name} is almost full", resource=db["DBInstanceArn"],
            evidence=[f"{free:.1f} GB free of {db['AllocatedStorage']} GB ({share:.0%})",
                      "Automatic growth is on" if grows else "Automatic growth is off"],
            why="AWS will add space by itself, so this is for information." if grows else "A full database stops accepting writes.",
            fix="Turn on storage autoscaling, then look for logs or old tables to remove.",
            undo="Storage can grow but cannot shrink.",
        )  # fmt: skip


# --- Cost -------------------------------------------------------------------------------------


def _servers(ctx) -> list[dict[str, Any]]:
    return [i for r in ctx.list("ec2", "describe_instances", "Reservations") for i in r["Instances"]]


@AWS.check("aws.unused-disk", "cost", "Disks attached to nothing")
def unused_disks(ctx) -> Found:
    for disk in ctx.list("ec2", "describe_volumes", "Volumes"):
        age = days_between(disk["CreateTime"], ctx.now)
        if disk.get("State") == "available" and age >= 7:
            cost = disk_month(disk)
            yield ctx.finding(
                "aws.unused-disk", "cost", severity="low", certainty="certain", monthly_cost=cost,
                title=f"Disk {named(disk, disk['VolumeId'])} is attached to nothing", resource=disk["VolumeId"],
                evidence=[f"{disk['Size']} GB {disk.get('VolumeType', '')}, state 'available', created {age} days ago",
                          f"About ${cost:,.2f} a month ({NOTE})"],
                why="You pay for the full size whether or not it is used.",
                fix="Take a snapshot, check that nobody needs the disk, then delete it.",
                undo="Create a new disk from the snapshot.",
                commands=[f"aws ec2 create-snapshot --region {ctx.region} --volume-id {disk['VolumeId']}"],
            )  # fmt: skip


@AWS.check("aws.unused-address", "cost", "Reserved addresses that nothing uses")
def unused_addresses(ctx) -> Found:
    for address in ctx.list("ec2", "describe_addresses", "Addresses"):
        if not address.get("AssociationId") and not address.get("InstanceId"):
            yield ctx.finding(
                "aws.unused-address", "cost", severity="low", certainty="certain", monthly_cost=round(PUBLIC_IP_MONTH, 2),
                title=f"Address {address.get('PublicIp', '')} is reserved but unused", resource=address.get("AllocationId", address.get("PublicIp", "")),
                evidence=["The address is linked to nothing", f"About ${PUBLIC_IP_MONTH:.2f} a month ({NOTE})"],
                why="AWS charges for reserved addresses even when they are idle.",
                fix="Release it, after checking that no DNS record or partner allow-list still uses it.",
                undo="A released address usually cannot be taken back.",
            )  # fmt: skip


@AWS.check("aws.idle-server", "cost", "Servers that do almost nothing")
def idle_servers(ctx) -> Found:
    start = ctx.now - timedelta(days=14)
    for server in _servers(ctx):
        if server["State"]["Name"] != "running" or server["LaunchTime"] > start or tag(server, "aws:autoscaling:groupName"):
            continue
        id = server["InstanceId"]
        points = ctx.call(
            "cloudwatch", "get_metric_statistics", Namespace="AWS/EC2", MetricName="CPUUtilization",
            Dimensions=[{"Name": "InstanceId", "Value": id}], StartTime=start, EndTime=ctx.now, Period=86400,
            Statistics=["Average", "Maximum"],
        ).get("Datapoints", [])  # fmt: skip
        if len(points) < 10:  # not enough days to judge
            continue
        average, peak = sum(p["Average"] for p in points) / len(points), max(p["Maximum"] for p in points)
        if average < 2 and peak < 10:
            yield ctx.finding(
                "aws.idle-server", "cost", severity="low", certainty="likely",
                title=f"Server {named(server, id)} does almost nothing", resource=id,
                evidence=[f"{server['InstanceType']}: average processor use {average:.1f}% over {len(points)} days, peak {peak:.1f}%",
                          "Memory and network use were not looked at"],
                why="You may be paying for a server nobody needs. OORTIA does not know its price yet.",
                fix="Ask who owns it. Stop it for a week before you delete anything, or move to a smaller size.",
                undo="Start the server again.",
            )  # fmt: skip


@AWS.check("aws.stopped-server", "cost", "Stopped servers whose disks still cost money")
def stopped_servers(ctx) -> Found:
    stopped = [s for s in _servers(ctx) if s["State"]["Name"] == "stopped"]
    if not stopped:
        return
    disks = ctx.list("ec2", "describe_volumes", "Volumes")
    for server in stopped:
        when = re.search(r"\((\d{4}-\d\d-\d\d) ", server.get("StateTransitionReason", ""))
        if not when:
            continue
        days = days_between(datetime.fromisoformat(when.group(1)).replace(tzinfo=UTC), ctx.now)
        id = server["InstanceId"]
        cost = round(sum(disk_month(d) for d in disks if any(a.get("InstanceId") == id for a in d.get("Attachments", []))), 2)
        if days >= 30 and cost:
            yield ctx.finding(
                "aws.stopped-server", "cost", severity="low", certainty="certain", monthly_cost=cost,
                title=f"Server {named(server, id)} has been off for {days} days but still costs money", resource=id,
                evidence=[f"Stopped on {when.group(1)}", f"Its disks cost about ${cost:,.2f} a month ({NOTE})"],
                why="A stopped server is free, but its disks are not.",
                fix="If nobody needs it, make an image of it and then remove the server and its disks.",
                undo="Start a new server from the image.",
            )  # fmt: skip


# --- Upkeep -----------------------------------------------------------------------------------


@AWS.check("aws.certificate-ending", "upkeep", "Certificates about to run out")
def certificates(ctx) -> Found:
    # Without this filter AWS lists only one kind of key and leaves the others out.
    kinds = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]
    for item in ctx.list("acm", "list_certificates", "CertificateSummaryList", Includes={"keyTypes": kinds}):
        cert = ctx.call("acm", "describe_certificate", CertificateArn=item["CertificateArn"])["Certificate"]
        if not cert.get("NotAfter") or not cert.get("InUseBy"):
            continue
        left = days_between(ctx.now, cert["NotAfter"])
        if left > 30:
            continue
        renewal = cert.get("RenewalSummary", {}).get("RenewalStatus", "none")
        yield ctx.finding(
            "aws.certificate-ending", "upkeep", severity="critical" if left < 7 else "high", certainty="certain",
            title=f"The certificate for {cert['DomainName']} {'has run out' if left < 0 else f'runs out in {left} days'}",
            resource=item["CertificateArn"],
            evidence=[f"Valid until {cert['NotAfter']:%Y-%m-%d}", f"Used by {len(cert['InUseBy'])} service(s)", f"Automatic renewal: {renewal}"],
            why="Browsers show a security warning and block visitors once it runs out.",
            fix="If it was issued by AWS, restore its DNS validation record so it can renew. If imported, import a new one.",
            undo="Import the old certificate again.",
        )  # fmt: skip


@AWS.check("aws.old-runtime", "upkeep", "Lambda functions on versions AWS no longer patches")
def old_runtimes(ctx) -> Found:
    for fn in ctx.list("lambda", "list_functions", "Functions"):
        ends = RUNTIME_ENDS.get(fn.get("Runtime", ""))
        if not ends:
            continue
        left = (datetime.fromisoformat(ends).replace(tzinfo=UTC) - ctx.now).days
        if left > 60:
            continue
        yield ctx.finding(
            "aws.old-runtime", "upkeep", severity="medium" if left < 0 else "low", certainty="certain",
            title=f"Function {fn['FunctionName']} runs on {fn['Runtime']}, which AWS {'no longer patches' if left < 0 else 'stops patching soon'}",
            resource=fn["FunctionArn"], evidence=[f"Runtime {fn['Runtime']}", f"AWS support ends on {ends}"],
            why="New security holes stay open, and AWS will later block updates to the function.",
            fix="Move to a newer version of the same language, and test the function first.",
            undo="Set the old runtime again, while AWS still allows it.",
        )  # fmt: skip


# --- Deployments and incidents ----------------------------------------------------------------


@AWS.check("aws.failed-stack", "deployments", "Deployments that failed and were left behind")
def failed_stacks(ctx) -> Found:
    stuck = {"ROLLBACK_FAILED", "UPDATE_ROLLBACK_FAILED", "DELETE_FAILED", "CREATE_FAILED"}
    for stack in ctx.list("cloudformation", "describe_stacks", "Stacks"):
        state = stack["StackStatus"]
        if state in stuck or state in ("ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"):
            when = stack.get("LastUpdatedTime") or stack["CreationTime"]
            yield ctx.finding(
                "aws.failed-stack", "deployments", severity="high" if state in stuck else "medium", certainty="certain",
                title=f"The last deployment of {stack['StackName']} failed", resource=stack["StackId"],
                evidence=[f"CloudFormation state {state}", f"Last changed {when:%Y-%m-%d}"],
                why="It is stuck, and new deployments will be refused until it is repaired."
                if state in stuck else "What is live is older than what someone meant to release.",
                fix="Open the stack's events, find the first failure, fix its cause and deploy again.",
                undo="Nothing to undo: this step only looks.",
            )  # fmt: skip


@AWS.check("aws.alarm-on", "incidents", "Alarms that are going off now")
def alarms(ctx) -> Found:
    for alarm in ctx.list("cloudwatch", "describe_alarms", "MetricAlarms", StateValue="ALARM", AlarmTypes=["MetricAlarm"]):
        if alarm["AlarmName"].startswith("TargetTracking-"):
            continue  # part of normal automatic scaling
        since = alarm.get("StateTransitionedTimestamp") or alarm.get("StateUpdatedTimestamp")
        days = days_between(since, ctx.now) if since else 0
        yield ctx.finding(
            "aws.alarm-on", "incidents", severity="high" if days < 7 else "low", certainty="certain",
            title=f"Alarm {alarm['AlarmName']} is going off", resource=alarm["AlarmArn"],
            evidence=[f"Watches {alarm.get('Namespace', '')} {alarm.get('MetricName', '')}",
                      f"On since {since:%Y-%m-%d %H:%M} UTC" if since else "Start time unknown"],
            why="Someone set this alarm to show that something is wrong."
            if days < 7 else "It has been on for over a week, so people may have stopped listening to it.",
            fix="Check what changed just before it started. If the alarm is out of date, correct or delete it.",
            undo="Nothing to undo: this step only looks.",
        )  # fmt: skip
