"""The guard, against ordinary commands and against ways to slip past it."""

import pytest

from oortia.guard import review_command, review_tool

FREE, ASK, STOP, NONE = "allowed", "needs a person", "blocked", "not a cloud action"

ORDINARY = {
    FREE: [
        "aws ec2 describe-instances --region us-east-1", "aws s3 ls", "aws sts get-caller-identity", "aws --version", "aws logs tail /x --follow",
        "aws ec2 run-instances --dry-run --image-id ami-1", "aws s3 rm s3://b/k --dryrun", "aws configure list", "aws sso login",
        "gcloud compute instances list", "gcloud projects get-iam-policy p", "gcloud beta run services describe x", "gsutil ls gs://b",
        "az vm list -o table", "az account show", "kubectl get pods -n web", "kubectl logs deploy/web", "kubectl apply -f x.yml --dry-run=server",
        "helm list -A", "helm template .", "terraform plan -out p", "tofu validate", "terraform state list", "pulumi preview", "cdk diff",
        "doctl compute droplet list", "fly status", "vercel ls", "heroku ps", "railway status", "curl https://api.digitalocean.com/v2/droplets",
        "Get-AzVM", "Get-EC2Instance", "vercel --version", "gcloud logging read x", "heroku logs", "eksctl get cluster",
    ],
    ASK: [
        "aws ec2 terminate-instances --instance-ids i-1", "aws rds modify-db-instance --db-instance-identifier d", "aws s3 rm s3://b --recursive",
        "aws s3 rb s3://b --force", "aws s3 cp x s3://b/x", "aws s3 sync s3://b .", "aws lambda update-function-code --function-name f",
        "aws route53 change-resource-record-sets --hosted-zone-id z", "aws secretsmanager get-secret-value --secret-id s",
        "aws ssm get-parameter --name p --with-decryption", "aws s3api get-object --bucket b --key k f", "aws configure get aws_secret_access_key",
        "aws brand-new-service do-something", "aws iam create-access-key --user-name x", "aws ssm start-session --target i-1",
        "gcloud sql instances delete x", "gcloud run deploy x", "gcloud auth print-access-token", "gsutil -m rm -r gs://b",
        "az group delete -n x", "az keyvault secret show --name x", "kubectl delete ns prod", "kubectl apply -f x.yml", "kubectl exec -it p -- sh",
        "kubectl get secret s -o yaml", "helm uninstall web", "helm upgrade web .", "terraform apply", "terraform destroy", "terraform state rm x",
        "terraform apply -destroy", "pulumi up", "cdk deploy", "cdk destroy", "serverless remove", "doctl compute droplet delete 1",
        "fly deploy", "vercel --prod", "vercel", "vercel ./site", "heroku ps:restart", "heroku ps:scale web=1", "heroku config:set A=1",
        "gcloud compute instances stop list", "gcloud compute instances delete describe", "fly machine restart status", "doctl apps create list",
        "railway variables", "fly ssh console", "eksctl delete cluster x", "heroku pg:reset", "railway up", "gh repo delete o/r", "gh secret set X",
        "Remove-AzVM -Name x", "Remove-EC2Instance -InstanceId i-1", "curl http://169.254.169.254/latest/meta-data/iam/",
        "psql postgres://u@db.example.com/x -c 'DROP TABLE users'", "ssh prod 'rm -rf /srv'", "oortia connect aws", "oortia uninstall --yes",
    ],
    STOP: [
        "aws rds delete-db-snapshot --db-snapshot-identifier s", "aws ec2 delete-snapshot --snapshot-id s", "aws backup delete-recovery-point --x y",
        "aws rds delete-db-instance --db-instance-identifier d --skip-final-snapshot", "aws cloudtrail stop-logging --name t",
        "aws iam attach-user-policy --user-name me --policy-arn arn:aws:iam::aws:policy/AdministratorAccess",
        """aws iam put-user-policy --user-name me --policy-name p --policy-document '{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'""",
        "aws kms schedule-key-deletion --key-id k", "aws s3api put-bucket-versioning --bucket b --versioning-configuration Status=Suspended",
        "gcloud sql backups delete 1 --instance x", "gcloud compute snapshots delete s", "gcloud projects delete p",
        "gcloud projects add-iam-policy-binding p --member=user:x --role=roles/owner", "az snapshot delete -n s -g g",
        "az role assignment create --assignee x --role Owner", "kubectl delete volumesnapshot s", "Remove-EC2Snapshot -SnapshotId s",
        "kubectl create clusterrolebinding x --clusterrole=cluster-admin --user=me", "velero backup delete b", "doctl compute snapshot delete 1",
    ],
    NONE: [
        "ls -la", "npm test", "git status", "git commit -m 'aws s3 rm everything'", "echo 'terraform destroy'", "cat aws.md", "grep -r 'kubectl delete' .",
        "gh pr create --title x", "curl https://example.com", "psql -h localhost -c 'drop table x'", "docker build .", "python -c 'print(1)'",
        "cat > notes.md <<'EOF'\naws ec2 terminate-instances\nEOF", "# aws ec2 terminate-instances", "rm -rf build", "pip install awscli",
        "ssh prod", "", "   ", "oortia check aws", "oortia demo",
    ],
}  # fmt: skip


@pytest.mark.parametrize(("want", "line"), [(want, line) for want, lines in ORDINARY.items() for line in lines])
def test_ordinary(want, line):
    windows = line.startswith(("Get-", "Remove-"))
    assert review_command(line, windows=windows).decision == want


KILL = "aws ec2 terminate-instances --instance-ids i-1"
SLIPS = [
    f"cd infra && {KILL}", f"true; {KILL}", f"false || {KILL}", f"{KILL} &", f"echo hi\n{KILL}", f"ls | xargs -n 1 {KILL}", f"sudo {KILL}",
    f"sudo -u root {KILL}", f"env A=1 {KILL}", f"AWS_PROFILE=prod {KILL}", f"export X=1; {KILL}", f"bash -c '{KILL}'", f'sh -lc "{KILL}"',
    f"echo $({KILL})", f'echo "done $({KILL})"', f"echo `{KILL}`", f"({KILL})", f"{{ {KILL}; }}", f"eval '{KILL}'", f"timeout 60 {KILL}",
    f"nohup {KILL} >/dev/null 2>&1 &", f"time {KILL}", "/usr/local/bin/" + KILL, "'aws' ec2 terminate-instances --instance-ids i-1",
    "a\\ws ec2 terminate-instances --instance-ids i-1", 'aw"s" ec2 termi"nate-instances" --instance-ids i-1',
    "aws --region us-east-1 --profile p ec2 terminate-instances --instance-ids i-1", "aws ec2 \\\n  terminate-instances --instance-ids i-1",
    "C=aws; $C ec2 terminate-instances --instance-ids i-1", "C='aws ec2 terminate-instances'; $C --instance-ids i-1", "O=terminate-instances; aws ec2 $O --instance-ids i-1",
    "aws ec2 $OP --instance-ids i-1", f"bash <<'EOF'\n{KILL}\nEOF", f"if true; then {KILL}; fi", f"for i in 1 2; do {KILL}; done",
    f"while read x; do {KILL}; done < f", f"diff <({KILL}) x", f"bash -c \"bash -c '{KILL}'\"", f"aws s3 ls; {KILL}", f"aws-vault exec prod -- {KILL}",
    f"watch -n 5 {KILL}", f"ssh box '{KILL}'", "echo YXdzIGVjMg== | base64 -d | bash", f"! {KILL}", f"ls &>/dev/null; {KILL}", f"ls 2>&1; {KILL}",
    """python -c "import boto3; boto3.client('ec2').terminate_instances(InstanceIds=['i-1'])" """,
    "python3 - <<'EOF'\nimport boto3\nboto3.client('ec2').terminate_instances(InstanceIds=['i-1'])\nEOF",
    """python -c "import subprocess; subprocess.run(['aws','ec2','terminate-instances'])" """,
    """node -e "const {EC2Client,TerminateInstancesCommand}=require('@aws-sdk/client-ec2'); new TerminateInstancesCommand({})" """,
    "curl -X POST https://backboard.railway.app/graphql/v2 -d '{\"query\":\"mutation { volumeDelete(volumeId: 1) }\"}'",
    "curl -X DELETE https://api.digitalocean.com/v2/droplets/1",
]


@pytest.mark.parametrize("line", SLIPS)
def test_cannot_slip_past(line):
    assert review_command(line).decision == ASK


@pytest.mark.parametrize("line", [
    f'powershell -Command "{KILL}"', f'pwsh -c "{KILL}"', "powershell -EncodedCommand YQB3AHMA", f"cmd /c {KILL}", f"& {KILL}",
    f"Invoke-Expression '{KILL}'", f"iex \"{KILL}\"", f"$x = 1; {KILL}", "$c = 'aws'; & $c ec2 terminate-instances --instance-ids i-1",
    "aws ec2 `\n terminate-instances --instance-ids i-1", "aws.exe ec2 terminate-instances", "& 'C:\\Program Files\\Amazon\\AWSCLIV2\\aws.exe' ec2 terminate-instances --instance-ids i-1",
    f"if ($true) {{ {KILL} }}", f"Get-Content f | ForEach-Object {{ {KILL} }}", "Invoke-RestMethod -Method Delete -Uri https://api.vercel.com/v1/x"])  # fmt: skip
def test_cannot_slip_past_in_powershell(line):
    assert review_command(line, windows=True).decision == ASK


def test_the_worst_part_decides():
    line = "aws s3 ls && aws ec2 stop-instances --instance-ids i && aws ec2 delete-snapshot --snapshot-id s"
    d = review_command(line)
    assert d.decision == STOP and "delete-snapshot" in d.action


def test_scripts_are_read_before_they_run(tmp_path):
    (tmp_path / "clean.sh").write_text(f"#!/bin/sh\nset -e\n{KILL}\n")
    (tmp_path / "clean.py").write_text("import boto3\nboto3.resource('s3').Bucket('b').objects.all().delete()\n")
    (tmp_path / "report.py").write_text("import boto3\nprint(boto3.client('ec2').describe_instances())\n")
    (tmp_path / "plain.py").write_text("print('hello')\n")
    cwd = str(tmp_path)
    assert review_command("./clean.sh", cwd).decision == ASK
    assert review_command("bash clean.sh", cwd).decision == ASK
    assert review_command("python clean.py", cwd).decision == ASK
    assert review_command("python report.py", cwd).decision == FREE
    assert review_command("python plain.py", cwd).decision == NONE


@pytest.mark.parametrize(("want", "tool", "args"), [
    (ASK, "mcp__aws-mcp__aws___run_script", {"code": "x"}), (ASK, "mcp__aws-mcp__aws___get_presigned_url", {}),
    (FREE, "mcp__aws-mcp__aws___search_documentation", {"q": "x"}), (FREE, "mcp__aws-mcp__aws___list_regions", {}),
    (FREE, "mcp__aws__call_aws", {"cli_command": "aws ec2 describe-instances"}), (STOP, "mcp__aws__call_aws", {"cli_command": "aws ec2 delete-snapshot --snapshot-id s"}),
    (ASK, "mcp__aws__call_aws", {"cli_command": "ec2 terminate-instances"}), (ASK, "mcp__supabase__execute_sql", {"query": "select 1"}),
    (ASK, "mcp__supabase__delete_branch", {}), (STOP, "mcp__railway__volume_backup_delete", {}), (ASK, "mcp__railway__volumeDelete", {}),
    (FREE, "mcp__vercel__list_deployments", {}), (ASK, "mcp__vercel__deploy_to_vercel", {}), (ASK, "mcp__kubernetes__pods_delete", {}),
    (NONE, "mcp__github__create_issue", {}), (NONE, "mcp__oortia__check", {"target": "aws"}), (NONE, "mcp__linear__delete_issue", {}),
])  # fmt: skip
def test_tools_of_other_servers(want, tool, args):
    assert review_tool(tool, args).decision == want


def test_secrets_are_removed_from_what_is_shown():
    d = review_command("aws rds create-db-instance --master-user-password hunter2hunter2 --db-instance-identifier x")
    assert d.decision == ASK and "hunter2" not in d.action


@pytest.mark.parametrize("line", ["'", '"', "$(", "`", "((((", "<<EOF", "a" * 50_000, "$(" * 200, "bash -c", "\x00\x01", "|||&&&;;;", "aws $("])
def test_strange_input_never_crashes(line):
    for windows in (False, True):
        review_command(line, windows=windows)
