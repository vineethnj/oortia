"""OORTIA must not be able to change anything, whatever a check or an AI asks for."""

import boto3
import pytest
from botocore.exceptions import UnknownServiceError

from oortia.aws.policies import POLICIES
from oortia.aws.readonly import ALLOWED, NotAllowed, ReadOnlyAWS, smallest_policy

EVERY = sorted((s, op) for s, ops in ALLOWED.items() for op in ops)


@pytest.mark.parametrize(("service", "operation"), EVERY)
def test_listed_calls_exist_and_only_read(service, operation):
    model = boto3.client(service, region_name="us-east-1").meta.service_model
    assert operation in model.operation_names
    assert operation.startswith(("Get", "List", "Describe"))
    returns_data = {"GetObject", "GetSecretValue", "GetParameter", "GetParameters", "GetItem", "GetPasswordData", "GetSessionToken"}
    assert operation not in returns_data


@pytest.mark.parametrize(
    ("service", "operation", "params"),
    [
        ("ec2", "terminate_instances", {"InstanceIds": ["i-1"]}),
        ("ec2", "create_tags", {"Resources": ["i-1"], "Tags": []}),
        ("rds", "delete_db_instance", {"DBInstanceIdentifier": "x"}),
        ("s3", "delete_bucket", {"Bucket": "x"}),
        ("s3", "get_object", {"Bucket": "x", "Key": "y"}),
        ("iam", "create_access_key", {}),
        ("secretsmanager", "get_secret_value", {"SecretId": "x"}),
        ("sts", "assume_role", {"RoleArn": "arn:aws:iam::123456789012:role/x", "RoleSessionName": "x"}),
        ("lambda", "invoke", {"FunctionName": "x"}),
    ],
)
def test_anything_else_never_leaves_the_computer(monkeypatch, service, operation, params):
    sent = []
    monkeypatch.setattr("botocore.httpsession.URLLib3Session.send", lambda self, request: sent.append(request.url))
    aws = ReadOnlyAWS()
    with pytest.raises(NotAllowed):
        aws.call(service, "us-east-1", operation, **params)
    with pytest.raises(NotAllowed):
        aws.list(service, "us-east-1", operation, "Items", **params)
    assert sent == []


def test_policy_names_are_real_aws_actions():
    renamed = {"elasticloadbalancing": "elbv2", "config": "config", "tag": "resourcegroupstaggingapi"}
    extra = {"s3:ListAllMyBuckets", "s3:GetBucketPublicAccessBlock", "s3:GetAccountPublicAccessBlock", "s3:GetEncryptionConfiguration",
             "s3:GetLifecycleConfiguration", "cloudtrail:LookupEvents", "account:CloseAccount"}  # real permissions with no call of the same name
    for _, policy in POLICIES.values():
        for action in policy["Statement"][0].get("Action") or policy["Statement"][0]["NotAction"]:
            service, name = action.split(":")
            try:
                names = boto3.client(renamed.get(service, service), region_name="us-east-1").meta.service_model.operation_names
            except UnknownServiceError:
                pytest.fail(f"{service} is not an AWS service")
            prefix = name.rstrip("*")
            assert action in extra or any(n == name or (name.endswith("*") and n.startswith(prefix)) for n in names), action


def test_smallest_policy_has_no_wildcards():
    actions = smallest_policy()["Statement"][0]["Action"]
    assert not any("*" in a for a in actions)
    assert len(actions) == len(set(actions)) >= 30
