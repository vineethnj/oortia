"""A simulated AWS account with known faults beside healthy twins. Scores what is found, missed and invented."""

import io
import json
import zipfile
from collections import Counter
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from oortia.engine import Oortia
from oortia.models import AREAS

LATER = datetime.now(UTC) + timedelta(days=120)


@pytest.fixture
def account(monkeypatch):
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        yield boto3.Session(region_name="us-east-1")


def plant(aws) -> set[tuple[str, str]]:
    """Returns the (check, name) pairs that should be found. Everything else here is healthy."""
    want = set()
    # Databases: one bad, one good
    rds = aws.client("rds")
    common = {"Engine": "postgres", "DBInstanceClass": "db.t3.small", "AllocatedStorage": 20, "MasterUsername": "u", "MasterUserPassword": "not-a-real-one"}
    rds.create_db_instance(DBInstanceIdentifier="bad-db", BackupRetentionPeriod=0, DeletionProtection=False, StorageEncrypted=False,
                           MultiAZ=False, PubliclyAccessible=True, **common)
    rds.create_db_instance(DBInstanceIdentifier="good-db", BackupRetentionPeriod=14, DeletionProtection=True, StorageEncrypted=True,
                           MultiAZ=True, PubliclyAccessible=False, **common)
    want |= {(c, "bad-db") for c in ("aws.database-no-backup", "aws.database-deletable", "aws.database-not-encrypted",
                                     "aws.database-one-zone", "aws.public-database")}
    # Buckets: open by list, open by policy, open but blocked, private
    s3 = aws.client("s3")
    for name in ("open-by-list", "open-but-blocked", "private-one"):
        s3.create_bucket(Bucket=name)
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    s3.create_bucket(Bucket="no-versions")
    s3.put_bucket_acl(Bucket="open-by-list", ACL="public-read-write")
    s3.put_bucket_acl(Bucket="open-but-blocked", ACL="public-read")
    s3.put_public_access_block(Bucket="open-but-blocked", PublicAccessBlockConfiguration=dict.fromkeys(
        ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True))
    want |= {("aws.public-bucket", "open-by-list"), ("aws.bucket-no-versions", "no-versions")}
    # People
    iam = aws.client("iam")
    for name in ("password-only", "robot-admin", "robot-small"):
        iam.create_user(UserName=name)
    iam.create_login_profile(UserName="password-only", Password="Not-a-real-1!")
    iam.create_group(GroupName="admins")
    iam.attach_group_policy(GroupName="admins", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    iam.add_user_to_group(GroupName="admins", UserName="robot-admin")
    iam.create_access_key(UserName="robot-admin")
    iam.create_access_key(UserName="robot-small")
    want |= {("aws.user-no-mfa", "password-only"), ("aws.admin-key", "robot-admin"), ("aws.old-key", "robot-admin"), ("aws.old-key", "robot-small")}
    # Network: an open database port in use, an open one that nothing uses, a closed one
    ec2 = aws.client("ec2")
    subnet = ec2.describe_subnets()["Subnets"][0]
    groups = {}
    for name, source in (("open-used", "0.0.0.0/0"), ("open-unused", "0.0.0.0/0"), ("office-only", "198.51.100.0/24")):
        groups[name] = ec2.create_security_group(GroupName=name, Description="x", VpcId=subnet["VpcId"])["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=groups[name], IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 5400, "ToPort": 5500, "IpRanges": [{"CidrIp": source}]}])
    for name in ("open-used", "office-only"):
        ec2.create_network_interface(SubnetId=subnet["SubnetId"], Groups=[groups[name]])
    want.add(("aws.open-port", groups["open-used"]))
    # Waste
    zone = subnet["AvailabilityZone"]
    spare = ec2.create_volume(AvailabilityZone=zone, Size=100, VolumeType="gp3")["VolumeId"]
    address = ec2.allocate_address(Domain="vpc")["AllocationId"]
    want |= {("aws.unused-disk", spare), ("aws.unused-address", address)}
    # Servers: one allows the old login service, one does not. Both have a disk without a copy.
    image = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    for tokens in ("optional", "required"):
        made = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, InstanceType="t3.micro", MetadataOptions={"HttpTokens": tokens})
        id = made["Instances"][0]["InstanceId"]
        disk = ec2.describe_volumes(Filters=[{"Name": "attachment.instance-id", "Values": [id]}])["Volumes"][0]["VolumeId"]
        want.add(("aws.disk-no-snapshot", disk))
        if tokens == "optional":
            want.add(("aws.old-metadata", id))
    # Tables
    ddb = aws.client("dynamodb")
    for name in ("table-bad", "table-good"):
        ddb.create_table(TableName=name, BillingMode="PAY_PER_REQUEST", KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
                         AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}])
    ddb.update_continuous_backups(TableName="table-good", PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True})
    want.add(("aws.table-no-backup", "table-bad"))
    # Functions: an old version with a secret in its settings, and a clean one
    role = iam.create_role(RoleName="fn", AssumeRolePolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))
    body = io.BytesIO()
    with zipfile.ZipFile(body, "w") as z:
        z.writestr("a.py", "def h(e, c): pass")
    for name, runtime, settings in (
        ("fn-bad", "python3.8", {"STRIPE": "sk_live_" + "a1B2c3D4e5F6g7H8"}),
        ("fn-good", "python3.13", {"STAGE": "live", "DB_SECRET_ARN": "arn:aws:secretsmanager:us-east-1:1:secret:x"}),
    ):
        aws.client("lambda").create_function(FunctionName=name, Runtime=runtime, Role=role["Role"]["Arn"], Handler="a.h",
                                             Code={"ZipFile": body.getvalue()}, Environment={"Variables": settings})
    want |= {("aws.secret-in-settings", "fn-bad"), ("aws.old-runtime", "fn-bad")}
    # An alarm that is on, and one that is not
    cw = aws.client("cloudwatch")
    for name, state in (("errors-high", "ALARM"), ("all-fine", "OK"), ("TargetTracking-x", "ALARM")):
        cw.put_metric_alarm(AlarmName=name, MetricName="Errors", Namespace="App", Statistic="Sum", Period=60, EvaluationPeriods=1,
                            Threshold=1, ComparisonOperator="GreaterThanThreshold")
        cw.set_alarm_state(AlarmName=name, StateValue=state, StateReason="test")
    want.add(("aws.alarm-on", "errors-high"))
    want.add(("aws.no-audit-log", "cloudtrail"))
    want.add(("aws.root-no-mfa", "root"))
    return want


def scan(regions=("us-east-1",)):
    from oortia.aws.readonly import ReadOnlyAWS
    from oortia.aws.scan import scan as run

    return run(ReadOnlyAWS(), "123456789012", regions, now=LATER)[1]


def test_scorecard(account, capsys):
    want = plant(account)
    outcome = scan()
    found = Counter()
    invented = []
    for f in outcome.findings:
        match = next(((c, n) for c, n in want if c == f.check and n in f.resource), None)
        if match:
            found[match] += 1
        else:
            invented.append((f.check, f.resource))
    missed = want - set(found)
    with capsys.disabled():
        print(f"\nplanted {len(want)}  found {len(found)}  missed {len(missed)}  invented {len(invented)}")
    assert not missed
    assert not invented
    assert all(n == 1 for n in found.values())
    broken = [n for n in outcome.not_checked if "internal error" in n.reason]
    assert not broken, broken


def test_no_secret_reaches_the_report(account):
    plant(account)
    everything = json.dumps([f.__dict__ for f in scan().findings])
    assert "sk_live_" not in everything
    keys = [k["AccessKeyId"] for u in ("robot-admin", "robot-small")
            for k in account.client("iam").list_access_keys(UserName=u)["AccessKeyMetadata"]]
    assert not any(k in everything for k in keys)


def test_scanning_changes_nothing(account):
    plant(account)
    calls = []

    def note(request, operation_name, **_):
        calls.append(operation_name)

    import botocore.session

    original = botocore.session.Session.create_client

    def create(self, *a, **k):
        client = original(self, *a, **k)
        client.meta.events.register("request-created.*.*", note)
        return client

    with pytest.MonkeyPatch.context() as m:
        m.setattr(botocore.session.Session, "create_client", create)
        scan()
    assert len(set(calls)) > 20
    assert all(c.startswith(("Get", "List", "Describe")) for c in calls)


def test_empty_account_is_not_called_healthy(account):
    engine = Oortia()
    engine.connect_aws("", "123456789012", "arn:aws:iam::123456789012:user/me")
    report = engine.check("aws", regions=["us-east-1"])
    assert set(report.coverage()) == set(AREAS)
    assert any("other regions" in n.what for n in report.not_checked)
    assert any("code repository" in n.what for n in report.not_checked)


def test_a_different_account_is_refused(account):
    engine = Oortia()
    engine.connect_aws("", "999999999999", "arn:aws:iam::999999999999:user/me")
    with pytest.raises(Exception, match="Nothing was read"):
        engine.check("aws")
