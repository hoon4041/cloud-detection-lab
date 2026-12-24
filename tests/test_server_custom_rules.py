"""Raw log lines -> server/sanitize.py -> detection, so rules are tested on what the sanitizer really produces."""

import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from cdl.server.detect import load_events, missing_fields, run_server_detection
from cdl.server.rules import load_server_rules
from tests.test_sanitize import s

RULES = Path("rules/server/custom")
T0 = datetime(2026, 12, 23, 1, 0, 0, tzinfo=timezone.utc)
A, B = "203.0.113.5", "198.51.100.7"


@pytest.fixture(scope="module")
def rules():
    return load_server_rules(RULES, "custom")


@pytest.fixture
def fired(tmp_path, rules):
    def _fired(ssh=(), web=()):
        argv = []
        for flag, lines in (("--ssh-log", ssh), ("--web-log", web)):
            if lines:
                path = tmp_path / flag.strip("-")
                path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                argv += [flag, str(path)]
        out, err = io.StringIO(), io.StringIO()
        assert s.main([*argv, *(["--service-prefix", "/api"] if web else [])], out, err, tz=timezone.utc) == 0, err.getvalue()
        events = tmp_path / "events.jsonl"
        events.write_text(out.getvalue(), encoding="utf-8")
        names = {r.key: r.path.stem for r in rules.events + rules.correlations}
        return {names[a.rule_id] for a in run_server_detection(load_events(events), rules)}
    return _fired


def sshd(second, message):
    return f"{(T0 + timedelta(seconds=second)).isoformat()} host sshd[1]: {message}"


def fail(second, user="kim.personal", ip=A, port=1):
    return sshd(second, f"Failed password for invalid user {user} from {ip} port {port} ssh2")


def login(second, method="password", ip=A):
    return sshd(second, f"Accepted {method} for kim.personal from {ip} port 9 ssh2")


def get(second, path="/", status=200, ip=A):
    stamp = (T0 + timedelta(seconds=second)).strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 5 "-" "Mozilla/5.0"'


def scan(start=0, n=20, step=15, ip=A):
    return [get(start + i * step, f"/missing-{i}.php", 404, ip) for i in range(n)]


USERS = ["root", "admin", "test", "ubuntu", "oracle"]


@pytest.mark.parametrize("ssh, expected", [
    ([fail(i * 15) for i in range(19)] + [fail(300)], True),
    ([fail(i * 15) for i in range(19)], False),
    ([fail(i * 15) for i in range(19)] + [fail(301)], False),
    ([fail(i, ip=ip) for i in range(10) for ip in (A, B)], False),
    ([sshd(i, f"Connection closed by authenticating user root {A} port {i} [preauth]") for i in range(20)], True),
])
def test_ssh_brute_force(fired, ssh, expected):
    assert ("ssh_brute_force" in fired(ssh)) is expected


@pytest.mark.parametrize("ssh, expected", [
    ([fail(i * 150, u) for i, u in enumerate(USERS)], True),
    ([fail(i * 150, u) for i, u in enumerate(USERS[:4])], False),
    ([fail(i, f"rare{i}") for i in range(10)], False),
    ([fail(i, u) for i, u in enumerate(USERS[:4])] + [fail(601, USERS[4])], False),
])
def test_ssh_many_usernames(fired, ssh, expected):
    assert ("ssh_many_usernames" in fired(ssh)) is expected


@pytest.mark.parametrize("method, expected", [("password", True), ("keyboard-interactive/pam", True), ("publickey", False)])
def test_ssh_password_login(fired, method, expected):
    assert ("ssh_password_login" in fired([login(0, method)])) is expected


FIVE = [fail(i) for i in range(5)]


@pytest.mark.parametrize("ssh, expected", [
    (FIVE + [login(10)], True),
    (FIVE + [login(4 + 3600)], True),
    (FIVE + [login(4 + 3601)], False),
    (FIVE[:4] + [login(10)], False),
    ([login(0)] + [fail(i) for i in range(1, 6)], False),
    (FIVE + [login(10, "publickey")], False),
    (FIVE + [login(10, ip=B)], False),
])
def test_ssh_login_after_failures(fired, ssh, expected):
    assert ("ssh_login_after_failures" in fired(ssh)) is expected


@pytest.mark.parametrize("path, expected", [
    ("/.env", True), ("/api/.env", True), ("/app/.git/config", True), ("/WP-LOGIN.php", True), ("/vendor/phpunit/x.php", True),
    ("/environment", False), ("/.well-known/security.txt", False), ("/gitlab", False),
])
def test_web_sensitive_path(fired, path, expected):
    assert ("web_sensitive_path" in fired(web=[get(0, path, 404)])) is expected


@pytest.mark.parametrize("path, status, expected", [
    ("/.git/config", 200, True), ("/.git/config", 403, False), ("/.git/config", 404, False), ("/.git/config", 301, False),
    ("/", 200, False),
])
def test_web_sensitive_path_ok(fired, path, status, expected):
    assert ("web_sensitive_path_ok" in fired(web=[get(0, path, status)])) is expected


@pytest.mark.parametrize("web, expected", [
    (scan(), True),
    (scan(n=19), False),
    (scan(n=19) + [get(301, "/last", 404)], False),
    ([get(i, "/same", 404) for i in range(50)], False),
    ([get(i, f"/api/item-{i}", 404) for i in range(50)], False),
])
def test_web_scan(fired, web, expected):
    assert ("web_scan" in fired(web=web)) is expected


SCAN_END = 19 * 15


@pytest.mark.parametrize("ssh, expected", [
    ([fail(SCAN_END + 3600)], True),
    ([fail(SCAN_END + 3601)], False),
    ([fail(0)], False),
    ([fail(SCAN_END + 10, ip=B)], False),
])
def test_web_scan_then_ssh(fired, ssh, expected):
    assert ("web_scan_then_ssh" in fired(ssh, scan())) is expected


def test_exactly_eight_alerting_rules(rules):
    levels = {r.path.stem: r.level for r in rules.events + rules.correlations if r.alerts}
    assert rules.rejected == [] and levels == {
        "ssh_brute_force": "medium", "ssh_many_usernames": "medium", "ssh_login_after_failures": "high",
        "ssh_password_login": "medium", "web_sensitive_path": "low", "web_sensitive_path_ok": "high",
        "web_scan": "medium", "web_scan_then_ssh": "medium"}
    assert all(not missing_fields(r) for r in rules.events)


def test_both_sensitive_path_rules_share_one_list():
    lists = [yaml.safe_load((RULES / f"{n}.yml").read_text(encoding="utf-8"))["detection"]["path"]
             for n in ("web_sensitive_path", "web_sensitive_path_ok")]
    assert lists[0] == lists[1] and len(lists[0]["cs-uri-stem|contains"]) == 26


def test_normal_operation_is_quiet(fired):
    web = [get(i, p) for i, p in enumerate(["/", "/index.html", "/api/user/kim", "/assets/app.js"] * 25)]
    web += [get(200 + i, p, 404) for i, p in enumerate(["/favicon.ico", "/robots.txt", "/apple-touch-icon.png"])]
    assert fired([login(i * 100, "publickey") for i in range(3)], web) == set()


def test_every_rule_documents_itself():
    for path in RULES.rglob("*.yml"):
        d = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert d["name"] == path.stem and d["id"] and d["description"], path
        assert path.parent.name == "base" or (d["level"] and d["falsepositives"] and d["tags"]), path
