import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from oortia.engine import NotConnected, Oortia
from oortia.models import AREAS, Finding, NotChecked, Report
from oortia.redact import MASK, clean, redact, replace_them, secret_kind, settings_with_secrets
from oortia.store import Store

# Built from parts so that secret scanners do not mistake this file for a leak.
SECRETS = [
    "AKIA" + "ABCDEFGHIJKLMNOP", "ghp_" + "a1" * 20, "github_pat_" + "a1" * 30, "xoxb-" + "1234567890-abcdef", "sk_live_" + "a1b2" * 5,
    "sk-ant-" + "a1b2" * 8, "npm_" + "a1b2" * 9, "eyJ" + "hbGciOiJI" + ".eyJ" + "zdWIiOiIx" + "." + "a1b2c3d4e5",
    "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
]  # fmt: skip


@pytest.mark.parametrize("value", SECRETS)
def test_known_secrets_are_removed(value):
    text = redact(f"before {value} after")
    assert value not in text and MASK in text and text.startswith("before") and text.endswith("after")
    assert secret_kind(value)


@pytest.mark.parametrize("text", [
    "password=hunter2hunter2", "DB_PASSWORD: hunter2hunter2", '"secret": "hunter2hunter2"', "postgres://bob:hunter2hunter2@db.example.com/x",
    "Authorization: Bearer hunter2hunter2", "--master-user-password hunter2hunter2", "--password=hunter2hunter2", "api_key = 'hunter2hunter2'"])
def test_named_secrets_are_removed(text):
    assert "hunter2" not in redact(text)
    assert redact(redact(text)) == redact(text)


@pytest.mark.parametrize("text", ["The password is old", "secrets versions list", "arn:aws:s3:::my-bucket", "token count: 12", "https://example.com/a?b=c"])
def test_ordinary_text_is_left_alone(text):
    assert redact(text) == text


def test_clean_leaves_one_visible_line():
    assert clean("a\n\nb\u202e\u200bc\x1b[31m\x00") == "a bc[31m"
    assert len(clean("x" * 999)) == 200


def finding(**k):
    base = dict(check="c", area="security", severity="low", certainty="certain", title="t", resource="r", evidence=["e"], why="w", fix="f")
    return Finding(**(base | k))


def test_a_finding_needs_evidence_and_known_words():
    for bad in ({"evidence": []}, {"severity": "bad"}, {"certainty": "maybe"}, {"area": "x"}):
        with pytest.raises(ValueError):
            finding(**bad)


def test_finding_id_is_stable_and_specific():
    assert finding().id == finding(title="other words").id
    assert len({finding(resource=r, region=g).id for r in "ab" for g in "cd"}) == 4


def report(findings=(), gaps=(), run=None, total=None):
    return Report("s", "aws", "1", "", "", [], list(findings), list(gaps), run or {}, total or {})


def test_coverage_never_overstates():
    r = report(gaps=[NotChecked("cost", "x", "y")], run={"security": 2, "backups": 1, "cost": 3}, total={"security": 2, "backups": 2, "cost": 3, "upkeep": 1})
    seen = r.coverage()
    assert set(seen) == set(AREAS)
    assert (seen["security"], seen["backups"], seen["cost"]) == ("checked", "partly checked", "partly checked")
    assert seen["upkeep"] == seen["incidents"] == "not checked"


def test_ranking_groups_repeats_and_respects_dismissal():
    many = [finding(check="disk", resource=str(n), monthly_cost=n) for n in range(5)]
    top = finding(check="db", severity="critical", certainty="likely")
    r = report([*many, top])
    groups = r.groups()
    assert [len(g) for g in groups] == [1, 5] and groups[0][0] is top and groups[1][0].monthly_cost == 4
    assert [len(g) for g in r.groups({top.id, many[0].id})] == [4]


def test_report_survives_storage():
    r = report([finding(monthly_cost=1.5)], [NotChecked("cost", "a", "b", "c")], {"security": 1}, {"security": 1})
    assert Report.from_dict(json.loads(json.dumps(r.to_dict()))) == r


def test_record_shows_tampering():
    store = Store()
    for n in range(5):
        store.log("x", {"n": n})
    assert store.verify()[0]
    with sqlite3.connect(store.path) as db:
        db.execute("UPDATE record SET data='{}' WHERE seq=3")
    db.close()
    assert store.verify() == (False, "The record was changed at or just before entry 3.")


def test_record_shows_a_missing_entry():
    store = Store()
    for n in range(5):
        store.log("x", {"n": n})
    with sqlite3.connect(store.path) as db:
        db.execute("DELETE FROM record WHERE seq=2")
    db.close()
    assert not store.verify()[0]


def test_record_stays_whole_when_many_write_at_once():
    Store()
    with ThreadPoolExecutor(12) as pool:
        list(pool.map(lambda n: Store().log("x", {"n": n}), range(60)))
    assert Store().verify() == (True, "All 60 entries are intact.")


def test_record_holds_no_secrets():
    store = Store()
    store.log("guard", {"action": "x --password hunter2hunter2"})
    assert "hunter2" not in json.dumps(store.record())


def test_nothing_is_read_before_a_person_confirms(monkeypatch):
    monkeypatch.setattr("oortia.aws.readonly.ReadOnlyAWS.__init__", lambda *a: pytest.fail("AWS was contacted"))
    for target, command in (("aws", "oortia connect aws"), ("aws:prod", "oortia connect aws --profile prod"), ("github:a/b", "oortia connect github a/b")):
        with pytest.raises(NotConnected, match=command):
            Oortia().check(target)


@pytest.mark.parametrize("target", ["linode", "github:", "github:a", "github:../x", "github:a/b/c", "demo:x"])
def test_unknown_targets_are_refused(target):
    with pytest.raises(ValueError):
        Oortia().check(target)


# Secrets in the settings of a program. The first real account had several kinds that were missed.


def test_secrets_in_settings_are_named_and_never_shown():
    key = "AIza" + "b" * 35
    many, proof = settings_with_secrets({
        "MAPS": key, "BOT": "sk-" + "c" * 30, "DATABASE_URL": "postgresql://app:hunter2hunter2@db.example/shop", "CACHE": "rediss://:hunter3hunter3@cache.example:6379",
        "ENCRYPTION_KEY": "q" * 44, "GEO_LICENSE_KEY": "w" * 40, "LOG_TOKEN": "e" * 41, "SEARCHAPI_KEY": "r" * 24, "SMTP_PASS": "t" * 16, "JWT_SECRET": "y" * 43,
    }.items())  # fmt: skip
    text = " ".join(proof)
    assert many == 10 and "MAPS holds a value in the format of a Google API key" in proof and "BOT holds a value in the format of an AI provider key" in proof
    assert "DATABASE_URL holds an address with a password inside" in proof and "CACHE holds an address with a password inside" in proof
    assert all(name in text for name in ("ENCRYPTION_KEY", "GEO_LICENSE_KEY", "LOG_TOKEN", "SEARCHAPI_KEY", "SMTP_PASS", "JWT_SECRET"))
    assert not any(value in text for value in (key, "hunter", "qqqq", "wwww", "eeee"))
    assert "cannot be opened" in replace_them(proof, "a safe") and "cannot be opened" not in replace_them(["LOG_TOKEN"], "a safe")


@pytest.mark.parametrize(("name", "value"), [
    ("DATABASE_URL", "postgres://app:$(DB_PASSWORD)@db/shop"), ("DATABASE_URL", "postgres://app:${DB_PASSWORD}@db/shop"), ("DATABASE_URL", "postgres://app@db.example/shop"),
    ("DB_PASSWORD_FILE", "/run/secrets/db-password"), ("API_KEY", "projects/1/secrets/api-key/versions/3"), ("GOOGLE_CLIENT_ID", "1234567890-abcdef.apps.example"), ("SITE_KEY", "0x4AAAAAAAAAAAAAAA"),
    ("TOKEN", "on"), ("USE_ACCESS_TOKEN", "false"), ("PASSED_TESTS", "all of them"), ("SECRET_NAME", "database-login"), ("SITE", "https://shop.example:8080/a@b"), ("MONKEY", "a" * 40),
])  # fmt: skip
def test_settings_that_hold_no_secret(name, value):
    assert settings_with_secrets([(name, value)]) == (0, [])


def test_a_long_list_of_names_arrives_whole():
    names = [f"COMPANY_NUMBER_{i:02}_CLIENT_SECRET" for i in range(30)]
    many, proof = settings_with_secrets((name, "z" * 30) for name in names)
    shown = " ".join(Finding(id="f", check="c", area="security", severity="high", certainty="certain", title="t", resource="r", evidence=proof, why="", fix="", undo="").evidence)
    assert many == 30 and MASK not in shown and "..." not in shown and all(name in shown for name in names)
