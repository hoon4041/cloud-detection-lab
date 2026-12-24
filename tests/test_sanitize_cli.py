import builtins
import gzip
import io
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest

from cdl.server.detect import load_events
from tests.test_sanitize import KST, SCRIPT, s

MTIME = datetime(2026, 12, 24, tzinfo=timezone.utc).timestamp()
FAIL = "Dec 23 01:02:03 host sshd[1]: Failed password for root from {} port {} ssh2"
KEY_LOGIN = "Dec 23 01:02:03 host sshd[1]: Accepted publickey for deploy from {} port 9 ssh2: ED25519 SHA256:abc"
WEB = '{} - - [23/Dec/2026:01:02:03 +0900] "GET {} HTTP/1.1" 200 5 "-" "Mozilla/5.0"'
PRIVATE = "10." + "1.2.3"


@pytest.fixture
def log(tmp_path):
    def _log(name, lines, mtime=MTIME):
        path = tmp_path / name
        data = b"\n".join(x if isinstance(x, bytes) else x.encode() for x in lines) + b"\n"
        path.write_bytes(gzip.compress(data) if name.endswith(".gz") else data)
        os.utime(path, (mtime, mtime))
        return str(path)
    return _log


def run(*argv, **kw):
    out, err = io.StringIO(), io.StringIO()
    code = s.main([str(a) for a in argv], out, err, **{"tz": KST, **kw})
    return code, out.getvalue(), err.getvalue()


def events(text):
    rows = [json.loads(line) for line in text.splitlines()]
    assert rows.pop() == {"end": True, "events": len(rows)}
    return rows


CANARIES = {
    "ipv4": "198.51.100.77", "ipv6": "2001:db8:77::77", "user": "kim.personal", "password": "Hunter2pass",
    "nickname": "nickkim", "query token": "querysecret", "referer": "refsecret", "uuid": "5f2c3a4e-0000-4000-8000-00000000000a",
    "email": "mailkim", "token": "abcDEF123456ghiJKL789", "phone": "010-1234-5678", "agent email": "agentkim",
    "remote user": "remotekim", "unknown line": "weirdsecret", "host": "hostcanary", "fingerprint": "FINGERPRINTX",
    "session": "sessionsecret", "korean": "%EA%B9%80%EC%B2%A0", "garbage": "garbagesecret", "method": "METHODSECRET",
}


def canary_logs(log, unknown=1):
    c = CANARIES
    stamp = f"Dec 23 01:02:03 {c['host']} sshd[1]: "
    ssh = [
        stamp + f"Failed password for {c['user']} from {c['ipv4']} port 1 ssh2",
        stamp + f"Failed password for invalid user {c['password']} from {c['ipv6']} port 2 ssh2",
        stamp + f"message repeated 2 times: [ Failed password for {c['user']} from {c['ipv4']} port 3 ssh2]",
        stamp + f"Accepted publickey for {c['user']} from {c['ipv4']} port 4 ssh2: ED25519 SHA256:{c['fingerprint']}",
        stamp + f"Connection closed by invalid user {c['password']} {c['ipv6']} port 5 [preauth]",
        *[stamp + f"Received disconnect from {c['ipv4']} port 6:11: Bye [preauth]"] * 20,
        *[stamp + f"{c['unknown line']} {c['ipv4']}"] * unknown,
        f"Dec 23 01:02:03 {c['host']} CRON[3]: {c['unknown line']}",
    ]
    paths = [f"/api/user/{c['nickname']}", f"/api/user/{c['nickname']}/.git/config", f"/x?t={c['query token']}",
             f"/x/{c['uuid']}", f"/m/{c['email']}@b.example", f"/t/{c['token']}", f"/p/{c['phone']}",
             f"/x;jsessionid={c['session']}", f"/n/{c['korean']}", f"/ip/{c['ipv4']}", f"/ip/{c['ipv6']}"]
    web = [f'{c["ipv4"]} - {c["remote user"]} [23/Dec/2026:01:02:03 +0900] "GET {p} HTTP/1.1" 200 5 '
           f'"https://{c["referer"]}.example/" "Bot {c["agent email"]}@b.example {c["ipv4"]}"' for p in paths] * 3
    web += [f'{c["ipv6"]} - - [23/Dec/2026:01:02:03 +0900] "\\x16{c["garbage"]}" 400 5 "-" "-"',
            f'{c["ipv6"]} - - [23/Dec/2026:01:02:03 +0900] "{c["method"]} /y HTTP/1.1" 400 5 "-" "-"',
            *[f"{c['unknown line']} {c['ipv4']}"] * unknown]
    return ["--ssh-log", log("auth.log", ssh), "--web-log", log("access.log", web), "--service-prefix", "/api"]


@pytest.mark.parametrize("unknown, extra, code", [(1, [], 0), (1, ["--check"], 0), (30, [], 3), (30, ["--check"], 3)])
def test_nothing_personal_survives(log, unknown, extra, code):
    got, out, err = run(*canary_logs(log, unknown), *extra)
    assert got == code, err
    leaked = {name for name, value in CANARIES.items() if value.lower() in (out + err).lower()}
    assert leaked == set() and (out + err).isascii()


def test_output_loads_in_detector(log, tmp_path):
    code, out, _ = run(*canary_logs(log))
    path = tmp_path / "events.jsonl"
    path.write_text(out, encoding="utf-8")
    rows = load_events(path)
    assert code == 0 and len(rows) == 6 + 35 and len({e["eventID"] for e in rows}) == len(rows)


def test_same_ip_links_ssh_and_web(log):
    argv = ["--ssh-log", log("a", [FAIL.format("203.0.113.5", 1)]), "--web-log", log("w", [WEB.format("203.0.113.5", "/")]), "--no-service-prefix"]
    first, second = events(run(*argv)[1]), events(run(*argv)[1])
    assert first[0]["src"] == first[1]["src"] and first[0]["src"] != second[0]["src"]


def test_known_source_found_later_in_log(log):
    rows = events(run("--ssh-log", log("a", [FAIL.format("203.0.113.5", 1), FAIL.format("203.0.113.6", 2), KEY_LOGIN.format("203.0.113.5")]))[1])
    assert [e["src_known"] for e in rows] == [True, False, True]


def test_gz_and_rotation_order(log):
    new = log("auth.log", [FAIL.format("203.0.113.5", 1).replace("root", "admin")])
    old = log("auth.log.1.gz", [FAIL.format("203.0.113.5", 1)], MTIME - 86400)
    assert [e["user"] for e in events(run("--ssh-log", new, old, new)[1])] == ["root", "admin"]


@pytest.mark.parametrize("good, code", [(94, 3), (95, 0)])
def test_low_parse_rate_stops_without_output(log, good, code):
    web = log("w", [WEB.format("203.0.113.5", "/")] * good + ["weird"] * (100 - good))
    got, out, err = run("--ssh-log", log("a", [FAIL.format("203.0.113.5", 1)]), "--web-log", web, "--no-service-prefix")
    assert got == code and bool(out) == (code == 0) and f"parsed={good}.0%" in err and "weird" not in err


def test_parse_rate_is_not_rounded_up(log):
    got, _, err = run("--web-log", log("w", [WEB.format("203.0.113.5", "/")] * 9499 + ["weird"] * 501), "--no-service-prefix")
    assert got == 3 and "parsed=94.9%" in err


def test_no_relevant_lines_stops(log):
    code, out, err = run("--ssh-log", log("a", ["Dec 23 01:02:03 host CRON[3]: x"]))
    assert code == 3 and out == "" and "relevant=0" in err


def test_unreadable_file_stops(log, monkeypatch):
    code, out, err = run("--ssh-log", "nope.log")
    assert code == 2 and out == "" and "nope.log" in err
    path, real = log("a", [FAIL.format("203.0.113.5", 1)]), builtins.open

    def denied(file, *a, **k):
        if str(file) == path:
            raise PermissionError(13, "denied")
        return real(file, *a, **k)

    monkeypatch.setattr(builtins, "open", denied)
    code, out, err = run("--ssh-log", path)
    assert code == 2 and out == "" and "PermissionError" in err
    source = SCRIPT.read_text(encoding="utf-8")
    assert not re.search(r"subprocess|os\.system|setuid|sudo", source)


@pytest.mark.parametrize("argv", [[], ["--web-log", "w"], ["--web-log", "w", "--service-prefix", "/a", "--no-service-prefix"],
                                  ["--web-log", "w", "--service-prefix", "api"]])
def test_prefix_choice_is_required(argv, log, capsys):
    log("w", [WEB.format("203.0.113.5", "/")])
    assert run(*argv)[:2] == (2, "")


def test_check_prints_counts_only(log):
    old = log("auth.log.1", [FAIL.format("203.0.113.5", 1)] * 9, MTIME - 9)
    code, out, _ = run("--check", "--ssh-log", log("auth.log", [FAIL.format("203.0.113.5", 1), "", "Dec 23 01:02:03 h CRON[1]: x"]), old)
    assert code == 0 and out == "ssh files=2 lines=11 relevant=10 parsed=100.0% private_src=0.0% top_src=100.0%\n"


def test_check_reports_private_source_share(log):
    lines = [WEB.format(PRIVATE, "/")] * 3 + [WEB.format("203.0.113.5", "/")]
    code, out, err = run("--check", "--web-log", log("w", lines), "--no-service-prefix")
    assert code == 0 and "private_src=75.0%" in out and "proxy" in err


def test_undecodable_bytes_do_not_crash(log):
    bad = b'203.0.113.5 - - [23/Dec/2026:01:02:03 +0900] "GET /\xff\xfe HTTP/1.1" 200 5 "-" "\xea\xb9"'
    code, out, _ = run("--web-log", log("w", [bad]), "--no-service-prefix")
    assert code == 0 and out.isascii() and len(events(out)) == 1


def test_runs_from_standard_input(log):
    path = log("a", [FAIL.format("203.0.113.5", 1)])
    with SCRIPT.open("rb") as script:
        done = subprocess.run([sys.executable, "-", "--ssh-log", path], stdin=script, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert len(events(done.stdout)) == 1 and "ssh files=1" in done.stderr


def test_check_shows_when_one_address_stands_for_everyone(log):
    shared = "100.64." + "0.9"  # carrier-grade range that some load balancers use
    lines = [WEB.format(shared, "/")] * 9 + [WEB.format("203.0.113.5", "/")]
    _, out, err = run("--check", "--web-log", log("w", lines), "--no-service-prefix")
    assert "private_src=90.0% top_src=90.0%" in out and "proxy" in err
