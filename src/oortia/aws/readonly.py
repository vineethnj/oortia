"""The only door to AWS. It opens for the read calls listed here and nothing else.

The list is enforced in code, inside the AWS SDK's own request path, so a bug in a check or an AI
that has been tricked cannot get a write call out. To add a call, add it here; a test fails if it
is not a settings read.
"""

from __future__ import annotations

import threading
from typing import Any

import boto3
from botocore.config import Config

from .. import __version__

#: service -> the exact operations OORTIA may call. None of them returns stored data or secrets
#: on purpose: there is no GetObject, GetSecretValue, GetParameter or Decrypt.
ALLOWED: dict[str, frozenset[str]] = {
    "sts": frozenset({"GetCallerIdentity"}),
    "iam": frozenset(
        {
            "GetAccountSummary",
            "ListUsers",
            "GetLoginProfile",
            "ListMFADevices",
            "ListAccessKeys",
            "GetAccessKeyLastUsed",
            "ListAttachedUserPolicies",
            "ListGroupsForUser",
            "ListAttachedGroupPolicies",
        }
    ),
    "s3": frozenset(
        {"ListBuckets", "GetPublicAccessBlock", "GetBucketPolicyStatus", "GetBucketAcl", "GetBucketVersioning"}
    ),
    "s3control": frozenset({"GetPublicAccessBlock"}),
    "ec2": frozenset(
        {
            "DescribeRegions",
            "DescribeInstances",
            "DescribeSecurityGroups",
            "DescribeNetworkInterfaces",
            "DescribeVolumes",
            "DescribeSnapshots",
            "DescribeAddresses",
        }
    ),
    "rds": frozenset({"DescribeDBInstances"}),
    "dynamodb": frozenset({"ListTables", "DescribeContinuousBackups"}),
    "lambda": frozenset({"ListFunctions"}),
    "elbv2": frozenset({"DescribeTargetGroups", "DescribeTargetHealth"}),
    "cloudwatch": frozenset({"DescribeAlarms", "GetMetricStatistics"}),
    "cloudtrail": frozenset({"DescribeTrails", "GetTrailStatus"}),
    "cloudformation": frozenset({"DescribeStacks"}),
    "acm": frozenset({"ListCertificates", "DescribeCertificate"}),
}

# Where the permission's name differs from the call's name.
_IAM_SERVICE = {"elbv2": "elasticloadbalancing", "s3control": "s3"}
_IAM_ACTION = {
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3control", "GetPublicAccessBlock"): "s3:GetAccountPublicAccessBlock",
}


def permission(service: str, operation: str) -> str:
    """The IAM permission a call needs."""
    return _IAM_ACTION.get((service, operation), f"{_IAM_SERVICE.get(service, service)}:{operation}")


def smallest_policy() -> dict[str, Any]:
    """An IAM policy with exactly the permissions OORTIA uses."""
    actions = sorted({permission(s, op) for s, ops in ALLOWED.items() for op in ops})
    return {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "OortiaReadSettingsOnly", "Effect": "Allow", "Action": actions, "Resource": "*"}],
    }


class NotAllowed(PermissionError):
    """A call that is not on the read-only list. It never left this computer."""


def _refuse_unlisted(model=None, **_: Any) -> None:
    service, operation = model.service_model.service_name, model.name
    if operation not in ALLOWED.get(service, frozenset()):
        raise NotAllowed(f"OORTIA may only read settings. {service}:{operation} is not on its list, so it was not sent.")


class ReadOnlyAWS:
    """What checks receive instead of an AWS session. It can call(), list() and nothing else."""

    def __init__(self, profile: str | None = None) -> None:
        self._session = boto3.Session(profile_name=profile)
        self._clients: dict[tuple[str, str], Any] = {}
        self._lock = threading.Lock()

    @property
    def home_region(self) -> str:
        return self._session.region_name or "us-east-1"

    def _client(self, service: str, region: str) -> Any:
        with self._lock:  # creating clients is not thread-safe in boto3; using them is
            if (service, region) not in self._clients:
                client = self._session.client(
                    service,
                    region_name=region,
                    config=Config(
                        connect_timeout=5,
                        read_timeout=20,
                        retries={"mode": "standard", "max_attempts": 4},
                        user_agent_extra=f"oortia/{__version__}",
                    ),
                )
                # Two points in the request path: before parameters are read, and before sending.
                client.meta.events.register_first("provide-client-params.*.*", _refuse_unlisted)
                client.meta.events.register_first("before-call.*.*", _refuse_unlisted)
                self._clients[service, region] = client
            return self._clients[service, region]

    def call(self, service: str, region: str, operation: str, **params: Any) -> dict[str, Any]:
        return getattr(self._client(service, region), operation)(**params)

    def list(self, service: str, region: str, operation: str, key: str, **params: Any) -> list[Any]:
        """Every page of a list, so a long account is never silently cut short."""
        client = self._client(service, region)
        if not client.can_paginate(operation):
            return getattr(client, operation)(**params).get(key) or []
        return [item for page in client.get_paginator(operation).paginate(**params) for item in page.get(key) or []]
