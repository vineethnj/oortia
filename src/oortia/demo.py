"""A made-up company, so anyone can see OORTIA work in a minute without a cloud.

The data is invented. The checks that read it are the real ones.
"""

from __future__ import annotations

import base64
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from botocore.exceptions import ClientError

from .scan import Outcome

ACCOUNT, REPO = "111122223333", "acme/shop"


def _missing(code: str, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "demo"}}, operation)


class DemoAWS:
    """Answers the same questions as a real account."""

    home_region = "us-east-1"

    def __init__(self, now: datetime) -> None:
        self.now = now

    def ago(self, days: float) -> datetime:
        return self.now - timedelta(days=days)

    def list(self, service: str, region: str, operation: str, key: str, **params: Any) -> list[Any]:
        return self.call(service, region, operation, **params).get(key, [])

    def call(self, service: str, region: str, operation: str, **params: Any) -> dict[str, Any]:
        answer = getattr(self, f"{service}_{operation}", None)
        if region not in ("us-east-1", "global") and service not in ("iam", "s3", "s3control"):
            return {}
        return answer(**params) if answer else {}

    # Account and people
    def ec2_describe_regions(self):
        return {"Regions": [{"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]}

    def iam_get_account_summary(self):
        return {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0, "AccountPasswordPresent": 1}}

    def iam_list_users(self):
        return {"Users": [{"UserName": n, "Arn": f"arn:aws:iam::{ACCOUNT}:user/{n}"} for n in ("maya", "deploy-bot")]}

    def iam_get_login_profile(self, UserName):
        if UserName == "maya":
            return {"LoginProfile": {}}
        raise _missing("NoSuchEntity", "GetLoginProfile")

    def iam_list_access_keys(self, UserName):
        if UserName != "deploy-bot":
            return {}
        return {"AccessKeyMetadata": [{"AccessKeyId": "AKIADEMODEMODEMO1234", "Status": "Active", "CreateDate": self.ago(611)}]}

    def iam_get_access_key_last_used(self, AccessKeyId):
        return {"AccessKeyLastUsed": {"LastUsedDate": self.ago(1)}}

    def iam_list_attached_user_policies(self, UserName):
        return {"AttachedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}] if UserName == "deploy-bot" else []}

    # Storage
    def s3control_get_public_access_block(self, AccountId):
        raise _missing("NoSuchPublicAccessBlockConfiguration", "GetPublicAccessBlock")

    def s3_list_buckets(self, **_):
        return {"Buckets": [{"Name": n, "BucketRegion": "us-east-1"} for n in ("acme-invoices", "acme-website", "acme-logs")]}

    def s3_get_public_access_block(self, Bucket):
        on = Bucket == "acme-logs"
        return {"PublicAccessBlockConfiguration": {"IgnorePublicAcls": on, "RestrictPublicBuckets": on}}

    def s3_get_bucket_policy_status(self, Bucket):
        return {"PolicyStatus": {"IsPublic": Bucket == "acme-invoices"}}

    def s3_get_bucket_versioning(self, Bucket):
        return {"Status": "Enabled"} if Bucket == "acme-invoices" else {}

    # Servers
    def ec2_describe_security_groups(self):
        rule = {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        return {"SecurityGroups": [{"GroupId": "sg-0demo1", "GroupName": "database", "IpPermissions": [rule]}]}

    def ec2_describe_network_interfaces(self):
        return {"NetworkInterfaces": [{"Groups": [{"GroupId": "sg-0demo1"}], "Association": {"PublicIp": "203.0.113.10"}}]}

    def ec2_describe_volumes(self):
        spare = [
            {"VolumeId": f"vol-0spare{n}", "Size": size, "VolumeType": "gp3", "State": "available", "CreateTime": self.ago(200 + n)}
            for n, size in enumerate((500, 200, 100))
        ]
        return {"Volumes": spare}

    def ec2_describe_addresses(self):
        return {"Addresses": [{"PublicIp": "203.0.113.77", "AllocationId": "eipalloc-0demo"}]}

    # Databases
    def rds_describe_db_instances(self):
        base = {
            "DBInstanceStatus": "available", "StorageEncrypted": True, "MultiAZ": True, "AllocatedStorage": 100,
            "DeletionProtection": True, "BackupRetentionPeriod": 7, "PubliclyAccessible": False, "Endpoint": {"Port": 5432},
            "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-0demo1"}],
        }  # fmt: skip
        orders = base | {"BackupRetentionPeriod": 0, "DeletionProtection": False, "PubliclyAccessible": True}
        return {
            "DBInstances": [
                d | {"DBInstanceIdentifier": n, "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT}:db:{n}"}
                for n, d in (("orders", orders), ("reports", base))
            ]
        }

    def cloudwatch_get_metric_statistics(self, MetricName, Dimensions, **_):
        free = 6 if Dimensions[0]["Value"] == "reports" else 60
        return {"Datapoints": [{"Timestamp": self.ago(0.01), "Minimum": free * 1024**3}]}

    def cloudwatch_describe_alarms(self, **_):
        raise _missing("AccessDenied", "DescribeAlarms")  # shows what a missing permission looks like

    # The rest
    def cloudtrail_describe_trails(self):
        return {"trailList": [{"Name": "all", "TrailARN": "demo", "HomeRegion": "us-east-1", "IsMultiRegionTrail": True}]}

    def cloudtrail_get_trail_status(self, Name):
        return {"IsLogging": True}

    def lambda_list_functions(self):
        arn = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:send-receipt"
        return {
            "Functions": [
                {"FunctionName": "send-receipt", "FunctionArn": arn, "Runtime": "python3.9",
                 "Environment": {"Variables": {"MAIL_PASSWORD": "demo-value-not-real", "STAGE": "live"}}}
            ]
        }  # fmt: skip

    def acm_list_certificates(self, **_):
        return {"CertificateSummaryList": [{"CertificateArn": f"arn:aws:acm:us-east-1:{ACCOUNT}:certificate/demo"}]}

    def acm_describe_certificate(self, CertificateArn):
        end = self.now + timedelta(days=12, hours=1)
        return {
            "Certificate": {"DomainName": "shop.acme.example", "NotAfter": end, "InUseBy": ["demo"],
                            "RenewalSummary": {"RenewalStatus": "PENDING_VALIDATION"}}
        }  # fmt: skip


WORKFLOW = """on: push
jobs:
  deploy:
    steps:
      - uses: someone/deploy-action@v2
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          aws-access-key-id: ${{ secrets.AWS_KEY }}
"""


class DemoGitHub:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def get(self, path: str, **query: Any) -> Any:
        rest = path.removeprefix(f"/repos/{REPO}")
        if rest == "":
            return {"default_branch": "main"}
        if rest.startswith("/git/trees/"):
            return {"tree": [{"type": "blob", "path": p} for p in ("app.py", ".env.production", ".github/workflows/deploy.yml")]}
        if rest.startswith("/contents/"):
            return {"content": base64.b64encode(WORKFLOW.encode()).decode()}
        if rest == "/branches/main":
            return {"protected": False}
        if rest == "/actions/runs":
            run = {"workflow_id": 1, "name": "Deploy", "conclusion": "failure", "event": "push", "run_number": 214}
            return {"workflow_runs": [run | {"created_at": (self.now - timedelta(days=3)).isoformat()}]}
        return []

    def list(self, path: str, **query: Any) -> list[Any]:
        return []


def demo_server(now: datetime) -> dict[str, list[str]]:
    ends = now + timedelta(days=40)
    return {
        "system": ['PRETTY_NAME="Ubuntu 20.04.6 LTS"', 'NAME="Ubuntu"', 'VERSION_ID="20.04"', "ID=ubuntu", "ID_USER=1000", "SUDO=0",
                   "TOOLS=apt-get systemctl docker journalctl"],
        "uptime": ["8640000.00 100.00", "0.40 0.35 0.30 1/200 999", "2"],
        "memory": ["MemTotal: 4000000 kB", "MemAvailable: 1900000 kB", "SwapFree: 0 kB"],
        "disk": ["Filesystem 1024-blocks Used Available Capacity Mounted on", "/dev/vda1 83886080 78643200 5242880 94% /"],
        "inodes": ["/dev/vda1 5242880 400000 4842880 8% /"],
        "listening": ['LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=9,fd=6))', "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*",
                      "LISTEN 0 80 127.0.0.1:3306 0.0.0.0:*", "LISTEN 0 511 0.0.0.0:443 0.0.0.0:*"],
        "sshd": ["passwordauthentication yes", "permitrootlogin yes", "permitemptypasswords no"], "sshd_files": [],
        "firewall": ["Status: inactive", "-P INPUT ACCEPT"], "accounts": ["root"], "empty_passwords": ["DONE:"],
        "apt": ["Inst openssl [1.1.1f-1] (1.1.1f-2 Ubuntu:20.04/focal-security [amd64])", f"LISTS {int(now.timestamp()) - 86400}",
                f"NOW {int(now.timestamp())}", "FILES 12", "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."],
        "apt_auto": [], "restart": ["REQUIRED", "linux-image-5.4.0-216-generic"],
        "failed": ["invoice-worker.service loaded failed failed Sends invoices", "DONE"], "containers": ["web|running|Up 3 days", "DONE"],
        "certificate": ["subject=CN = blog.acme.example", f"notAfter={ends:%b} {ends.day} 12:00:00 {ends.year} GMT"], "certificate_files": [],
        "memory_killed": ["0", "DONE"], "backup_tools": [], "own_timers": [], "databases": ["/var/lib/mysql/mysql"],
    }  # fmt: skip


def look(areas: Sequence[str] | None = None) -> tuple[str, list[str], Outcome]:
    from .aws.scan import scan as scan_aws
    from .github.checks import scan as scan_github
    from .server.checks import scan as scan_server
    from .server.reader import Address

    now = datetime.now(UTC)
    regions, cloud = scan_aws(DemoAWS(now), ACCOUNT, None, areas, now)
    machine = Address("deploy", "203.0.113.40", 22, True)
    for more in (
        scan_server(demo_server(now), machine, "blog", areas, now, probe=lambda port: port == 6379),
        scan_github(DemoGitHub(now), REPO, areas, now),
    ):
        cloud.findings += more.findings
        cloud.not_checked += [gap for gap in more.not_checked if gap.what != "Your code repository"]
        cloud.run += more.run
        cloud.total += more.total
    return f"made-up AWS account {ACCOUNT}, server {machine} and repository {REPO}", regions, cloud
