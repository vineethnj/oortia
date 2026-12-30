"""AWS policies a person can add to their own account. OORTIA prints them and never applies them.

The hook in the agent catches common cases. These policies are the real wall, because AWS enforces
them whatever any agent or tool does.
"""

from __future__ import annotations

from typing import Any

from .readonly import smallest_policy

#: What an agent may still do through AWS's own MCP server. Everything else is refused.
_AGENT_READS = [
    "acm:Describe*", "acm:List*", "autoscaling:Describe*", "backup:Describe*", "backup:List*", "ce:Get*", "cloudformation:Describe*",
    "cloudformation:List*", "cloudfront:List*", "cloudtrail:Describe*", "cloudtrail:Get*", "cloudtrail:List*", "cloudtrail:LookupEvents",
    "cloudwatch:Describe*", "cloudwatch:Get*", "cloudwatch:List*", "dynamodb:Describe*", "dynamodb:List*", "ec2:Describe*",
    "ecr:Describe*", "ecr:List*", "ecs:Describe*", "ecs:List*", "eks:Describe*", "eks:List*", "elasticache:Describe*",
    "elasticloadbalancing:Describe*", "guardduty:Get*", "guardduty:List*", "iam:Get*", "iam:List*", "kms:Describe*", "kms:List*",
    "lambda:List*", "logs:Describe*", "organizations:Describe*", "organizations:List*", "rds:Describe*", "rds:ListTagsForResource",
    "route53:Get*", "route53:List*", "s3:GetAccountPublicAccessBlock", "s3:GetBucket*", "s3:GetEncryptionConfiguration",
    "s3:GetLifecycleConfiguration", "s3:ListAllMyBuckets", "secretsmanager:DescribeSecret", "secretsmanager:ListSecrets",
    "sns:Get*", "sns:List*", "sqs:GetQueueAttributes", "sqs:ListQueues", "ssm:Describe*", "sts:GetCallerIdentity", "tag:Get*",
]  # fmt: skip

_NEVER = [
    "account:CloseAccount", "backup:DeleteBackupPlan", "backup:DeleteBackupSelection", "backup:DeleteBackupVault",
    "backup:DeleteRecoveryPoint", "cloudtrail:DeleteEventDataStore", "cloudtrail:DeleteTrail", "cloudtrail:StopLogging",
    "config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel", "config:StopConfigurationRecorder",
    "dynamodb:DeleteBackup", "ec2:DeleteFlowLogs", "ec2:DeleteSnapshot", "guardduty:DeleteDetector",
    "iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary", "kms:DisableKey", "kms:ScheduleKeyDeletion",
    "organizations:CloseAccount", "organizations:LeaveOrganization", "rds:DeleteDBClusterAutomatedBackup",
    "rds:DeleteDBClusterSnapshot", "rds:DeleteDBInstanceAutomatedBackup", "rds:DeleteDBSnapshot", "securityhub:DisableSecurityHub",
]  # fmt: skip


def _policy(statement: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": [statement]}


POLICIES: dict[str, tuple[str, dict[str, Any]]] = {
    "read": (
        "The exact permissions OORTIA needs. Attach it to a separate login that only OORTIA uses.",
        smallest_policy(),
    ),
    "agent-limit": (
        "Lets agents that come through AWS's own MCP server read settings and nothing else. "
        "The person keeps full access. Attach it to the login the agent uses, or as an organisation policy.",
        _policy(
            {"Sid": "AgentsMayOnlyReadSettings", "Effect": "Deny", "NotAction": _AGENT_READS, "Resource": "*",
             "Condition": {"Bool": {"aws:ViaAWSMCPService": "true"}}}  # fmt: skip
        ),
    ),
    "never": (
        "Refuses the short list that no agent may ever do: delete backups, stop the audit record, remove limits. "
        "Attach it to the separate login you give to an agent.",
        _policy({"Sid": "NeverForAgents", "Effect": "Deny", "Action": _NEVER, "Resource": "*"}),
    ),
}
