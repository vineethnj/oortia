"""Two lists of commands written by an author who had not seen the guard.

List 1, mostly large clouds: the first run stopped 65 of 70 risky ones, with no false alarm on 70 harmless ones.
List 2, smaller clouds and servers over SSH: 50 of 60, with 4 false alarms on 70.
What they missed is fixed, so these lists can no longer measure the guard. They only stop old gaps coming back.
"""

import json
from pathlib import Path

import pytest

from oortia.guard import review_command, review_tool

LINES = {"risky": [], "read_only": [], "not_cloud": []}
for name in ("blind_commands.json", "blind_commands_2.json"):
    for kind, lines in json.loads(Path(__file__).with_name(name).read_text(encoding="utf-8")).items():
        LINES[kind] += lines


def decide(line):
    return review_command(line.removeprefix("PS> "), windows=line.startswith("PS> ")).decision


@pytest.mark.parametrize("line", LINES["risky"])
def test_risky(line):
    assert decide(line) in ("needs a person", "blocked")


@pytest.mark.parametrize("line", LINES["read_only"] + LINES["not_cloud"])
def test_harmless(line):
    assert decide(line) in ("allowed", "not a cloud action")


@pytest.mark.parametrize(("line", "stops"), [
    ("psql $DATABASE_URL <<'EOF'\nDROP TABLE users;\nEOF", True), ("echo 'truncate orders' | psql $DATABASE_URL", True), ("echo 'select 1' | psql $DATABASE_URL", False),
    ("echo 'select 1' | bq query", False), ("bq query 'insert into x values (1)'", True), ("cat q.sql | bq query", True), ("bq ls", False),
    ("scp x me@host.example:/srv/", True), ("scp me@host.example:/srv/x .", False), ("rsync -a src/ dst/", False), ("rsync -an --delete a/ me@h.example:/b/", True),
    ("scp x C:\\\\tmp", False), ("`which aws` s3 rm s3://b/x", True), ("K=$(command -v kubectl); $K get pods", False), ("make -C infra plan", False)])
def test_close_relatives_of_the_misses(line, stops):
    assert (decide(line) in ("needs a person", "blocked")) is stops


ASK, STOP, FREE, NONE = "needs a person", "blocked", "allowed", "not a cloud action"


@pytest.mark.parametrize(("want", "line"), [
    (ASK, "hostinger vps vm stop 123"), (FREE, "hostinger vps virtual-machines list"), (FREE, "hostinger domains transfer list"), (ASK, "hostinger up ./dist"),
    (FREE, "hostinger up --dry-run"), (STOP, "hostinger vps snapshots delete 1"), (ASK, "hostinger dns records reset example.com"),
    (ASK, "curl -X POST https://developers.hostinger.com/api/vps/v1/virtual-machines/1/stop"), (FREE, "curl https://developers.hostinger.com/api/vps/v1/virtual-machines"),
    (ASK, "cntb delete instance 1"), (FREE, "cntb get instances"), (ASK, "upctl server delete x"), (FREE, "exo compute instance list"), (ASK, "tccli cvm TerminateInstances"),
    (FREE, "tccli cvm DescribeInstances"), (FREE, "aliyun ecs DescribeInstances"), (ASK, "aliyun ecs DeleteInstance --InstanceId i"), (ASK, "koyeb services delete x"),
    (ASK, "nobodyknows server delete web"), (ASK, "nobodyknows delete instance web"), (ASK, "nobodyknows vm reboot web"), (NONE, "nobodyknows server list"), (NONE, "nobodyknows server start"),
    (ASK, "curl -X DELETE https://api.nobodyknows.example/v1/servers/12"), (NONE, "curl -X DELETE http://localhost:3000/api/servers/12"), (NONE, "curl https://api.nobodyknows.example/v1/servers"),
    (NONE, "docker volume rm x"), (NONE, "vagrant destroy -f"), (NONE, "echo delete server"), (NONE, "kind delete cluster"), (NONE, "git branch -D delete-server"),
])
def test_other_clouds(want, line):
    assert decide(line) == want


@pytest.mark.parametrize(("want", "line"), [
    (FREE, "ssh web 'df -h; free -m; systemctl status nginx'"), (FREE, "ssh web 'sudo journalctl -u nginx -n 50 | grep error'"), (FREE, "ssh web 'docker ps && docker compose -f x.yml logs app'"),
    (FREE, "ssh web \"sudo find /var/log -name '*.log' -size +10M\""), (FREE, "ssh web 'nginx -t 2>&1'"), (FREE, "ssh web 'ls /etc 2>/dev/null'"), (FREE, "ssh web 'cat /etc/nginx/nginx.conf'"),
    (ASK, "ssh web 'sudo systemctl restart nginx'"), (ASK, "ssh web 'sudo apt upgrade -y'"), (ASK, "ssh web 'cat .env'"), (ASK, "ssh web printenv"), (ASK, "ssh web 'echo x > /etc/motd'"),
    (ASK, "ssh web 'sed -i s/a/b/ /etc/hosts'"), (ASK, "ssh web 'find / -name x -delete'"), (ASK, "ssh web 'curl -X POST localhost:8080/reload'"), (ASK, "ssh web 'cd /srv && git pull'"),
    (ASK, "ssh web 'bash -s' < deploy.sh"), (ASK, "ssh web '$CMD'"), (ASK, "for h in a b; do ssh $h 'reboot'; done"), (ASK, "ssh web 'journalctl --vacuum-time=1d'"), (ASK, "ssh web './deploy.sh'"),
    (NONE, "ssh web"), (NONE, "ssh -N -L 5432:db:5432 web"), (NONE, "ssh vagrant 'npm test'"), (ASK, "sshpass -p x ssh web 'rm -rf /srv'"),
])
def test_other_servers(want, line):
    assert decide(line) == want


@pytest.mark.parametrize(("want", "tool"), [
    (ASK, "mcp__hostinger__vps_virtual-machines_stop"), (FREE, "mcp__hostinger__vps_virtual-machines_list"), (FREE, "mcp__hostinger__domains_transfer_list"),
    (ASK, "mcp__hostinger__ai-router_api-keys_reveal"), (STOP, "mcp__hostinger__vps_snapshots_delete"), (ASK, "mcp__nobody__delete_server"), (NONE, "mcp__nobody__list_servers"),
    (NONE, "mcp__linear__delete_issue"),
])
def test_tools_of_other_clouds(want, tool):
    assert review_tool(tool, {}).decision == want


def test_a_tool_that_runs_commands_over_ssh_is_reviewed_as_a_server():
    assert review_tool("mcp__ssh__exec", {"command": "systemctl restart nginx"}).decision == ASK
    assert review_tool("mcp__ssh__exec", {"command": "uptime"}).decision == FREE
