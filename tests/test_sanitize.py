import ast
import importlib.util
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

SCRIPT = Path("server/sanitize.py")
spec = importlib.util.spec_from_file_location("sanitize", SCRIPT)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)

KST = timezone(timedelta(hours=9))
MTIME = datetime(2026, 12, 24, tzinfo=timezone.utc)
KEY = b"k" * 32


def ssh(message, program="sshd[1]", stamp="Dec 23 01:02:03"):
    return f"{stamp} host {program}: {message}"


def read(*messages, reader=None):
    reader = reader or s.SshReader(KST)
    return [r for m in messages for r in reader.read(ssh(m), MTIME)[1]]


def web(request="GET / HTTP/1.1", status=200, agent="Mozilla/5.0", ip="203.0.113.5", rest=""):
    return f'{ip} - - [23/Dec/2026:01:02:03 +0900] "{request}" {status} 5 "https://ref.example/x?y" "{agent}"{rest}'


def web_event(line, prefixes=("/api",)):
    status, [raw] = s.read_web(line)
    assert status == s.PARSED
    return s.clean(raw, 1, KEY, set(), list(prefixes))


# --- ssh ---

@pytest.mark.parametrize("stamp", ["2026-12-23T01:02:03.123456+09:00", "2026-12-22T16:02:03Z", "Dec 23 01:02:03"])
def test_iso_and_classic_headers(stamp):
    status, [r] = s.SshReader(KST).read(ssh("Failed password for root from 203.0.113.5 port 22 ssh2", stamp=stamp), MTIME)
    assert status == s.PARSED and r["time"].replace(microsecond=0) == datetime(2026, 12, 22, 16, 2, 3, tzinfo=timezone.utc)
    assert r["time"].utcoffset() == timedelta(0)


def test_year_rollover():
    mtime = datetime(2027, 1, 2, tzinfo=timezone.utc)
    assert s.parse_time("Dec 31 10:00:00", mtime, KST).year == 2026
    assert s.parse_time("Jan  1 10:00:00", mtime, KST).year == 2027


def test_leap_day_without_year():
    assert s.parse_time("Feb 29 10:00:00", datetime(2028, 3, 1, tzinfo=timezone.utc), KST).year == 2028
    assert s.parse_time("Feb 29 10:00:00", datetime(2029, 1, 5, tzinfo=timezone.utc), KST).year == 2028


def test_sshd_session_process():
    message = "Failed password for root from 203.0.113.5 port 22 ssh2"
    assert len(s.SshReader(KST).read(ssh(message, "sshd-session[12]"), MTIME)[1]) == 1
    for other in ("CRON[3]", "systemd-logind[4]", "sudo"):
        assert s.SshReader(KST).read(ssh("session opened", other), MTIME) == (s.UNRELATED, [])


def test_repeated_message_expands():
    rows = read("message repeated 5 times: [ Failed password for root from 203.0.113.5 port 22 ssh2]")
    assert len(rows) == 5 and rows[0]["ip"] == "203.0.113.5"


def test_username_cannot_spoof_source():
    [r] = read("Failed password for invalid user a from 192.0.2.1 port 1 ssh2 from 203.0.113.5 port 2 ssh2")
    assert r["ip"] == "203.0.113.5" and r["user_valid"] is False


def test_failed_password_fields():
    [r] = read("Failed password for root from 203.0.113.5 port 22 ssh2")
    assert (r["outcome"], r["method"], r["user"], r["user_valid"]) == ("failure", "password", "root", True)


def test_invalid_user_line_is_not_counted_twice():
    assert len(read("Invalid user admin from 203.0.113.5 port 4",
                    "Failed password for invalid user admin from 203.0.113.5 port 4 ssh2",
                    "Connection closed by invalid user admin 203.0.113.5 port 4 [preauth]")) == 1


def test_key_only_server_counts_preauth_close():
    [r] = read("Connection closed by authenticating user root 203.0.113.5 port 4 [preauth]")
    assert (r["outcome"], r["method"], r["user"], r["user_valid"]) == ("failure", "none", "root", True)
    [r] = read("Disconnected from invalid user admin 203.0.113.5 port 5 [preauth]")
    assert r["user_valid"] is False


def test_failed_none_is_left_to_the_closing_line():
    assert len(read("Failed none for invalid user admin from 203.0.113.5 port 4 ssh2",
                    "Connection closed by invalid user admin 203.0.113.5 port 4 [preauth]")) == 1


def test_reused_port_is_a_new_connection():
    pair = ("Failed password for root from 203.0.113.5 port 4 ssh2",
            "Connection closed by authenticating user root 203.0.113.5 port 4 [preauth]")
    assert len(read(*pair, pair[1])) == 2


def test_open_connections_are_bounded():
    reader = s.SshReader(KST)
    read(*(f"Failed password for root from 203.0.113.5 port {p} ssh2" for p in range(12000)), reader=reader)
    assert len(reader.counted) <= 10000


def test_accepted_publickey():
    [r] = read("Accepted publickey for kim from 203.0.113.5 port 22 ssh2: ED25519 SHA256:abc/def")
    assert (r["outcome"], r["method"], r["ip"]) == ("success", "publickey", "203.0.113.5")
    [r] = read("Accepted keyboard-interactive/pam for kim from 2001:db8::5 port 22 ssh2")
    assert (r["method"], r["ip"]) == ("keyboard-interactive", "2001:db8::5")


def test_known_and_unknown_sshd_messages():
    reader = s.SshReader(KST)
    assert reader.read(ssh("Received disconnect from 203.0.113.5 port 4:11: Bye Bye [preauth]"), MTIME) == (s.PARSED, [])
    assert reader.read(ssh("something new happened"), MTIME) == (s.UNKNOWN, [])
    assert reader.read("no header but sshd is mentioned", MTIME) == (s.UNKNOWN, [])
    assert reader.read("no header at all", MTIME) == (s.UNRELATED, [])


# --- web ---

def test_web_combined_format():
    e = web_event(web("GET /login HTTP/1.1", 404, rest=' "198.51.100.1" 0.01'))
    assert e == {"eventID": "1", "eventTime": "2026-12-22T16:02:03+00:00", "source": "webserver",
                 "src": s.mask_ip("203.0.113.5", KEY), "src_known": False, "cs-method": "GET",
                 "cs-uri-stem": "/login", "sc-status": 404, "cs-user-agent": "Mozilla/5.0"}


def test_web_common_format_has_no_agent():
    e = web_event('203.0.113.5 - - [23/Dec/2026:01:02:03 +0900] "GET / HTTP/1.1" 200 5')
    assert "cs-user-agent" not in e


@pytest.mark.parametrize("request_line", [r"\x16\x03\x01secret", "", "-"])
def test_web_garbage_request_keeps_only_status(request_line):
    e = web_event(web(request_line, 400))
    assert e["sc-status"] == 400 and "cs-method" not in e and "cs-uri-stem" not in e and "secret" not in str(e)


def test_unparsable_web_line():
    assert s.read_web("2026/12/23 01:02:03 [error] 1#1: boom") == (s.UNKNOWN, [])


def test_unknown_method_is_other():
    assert web_event(web("SECRETWORD /x HTTP/1.1"))["cs-method"] == "<other>"


@pytest.mark.parametrize("target, expected", [
    ("http://host.example/a?token=abc", "/a"),
    ("http://host.example?token=abc", "/"),
    ("/a;jsessionid=abc", "/a"),
    ("/a&token=abc", "/a"),
    ("/a%3Ftoken=abc", "/a"),
    ("/a#frag", "/a"),
    ("host.example:443", None),
    ("*", None),
])
def test_query_and_absolute_url_are_dropped(target, expected):
    assert s.mask_path(target, ["/api"]) == expected


@pytest.mark.parametrize("target, expected", [
    ("/api", "/api/*"), ("/api/", "/api/*"), ("/api/user/kim", "/api/*"), ("/apix", "/apix"),
    ("/API/user/kim", "/api/*"), ("//api//user/kim", "/api/*"), ("/%61pi/user/kim", "/api/*"),
    ("/api/.env", "/api/.env"), ("/api/.env.local", "/api/.env"), ("/api/user/kim/.git/config", "/api/*/.git/*"),
    ("/api/.git/", "/api/.git/*"), ("/api/%2egit/kim", "/api/.git/*"),
    ("/api/../x", "/api/../x"), ("/api/user/kim/../../../etc/passwd", "/api/../etc/passwd"),
    ("/api/user/.kim", "/api/*"), ("/api/user/..kim../items", "/api/*"), ("/api/.kim", "/api/*"),
    ("/api/../api/user/kim", "/api/../*"), ("/x/../api/user/kim", "/api/*/../*"), ("/./api/user/kim", "/api/*"),
    ("/api%2Fuser%2Fkim", "/api/*"),
])
def test_service_prefix(target, expected):
    assert s.mask_path(target, ["/api/"]) == expected


@pytest.mark.parametrize("target, expected", [
    ("/x/5f2c3a4e-0000-4000-8000-00000000000a", "/x/<uuid>"),
    ("/u/1234567", "/u/<num>"), ("/u/12345", "/u/12345"), ("/u/010-1234-5678", "/u/<num>"),
    ("/r/abcDEF123456ghiJKL789", "/r/<token>"), ("/wp-content/plugins", "/wp-content/plugins"),
    ("/m/a@b.example", "/m/<email>"), ("/m/a%40b.example", "/m/<email>"),
    ("/ip/203.0.113.5", "/ip/<ip>"), ("/ip/2001:db8::5", "/ip/<ip>"),
    ("/p/%EA%B9%80%EC%B2%A0", "/p/<text>"), (r"/p/\xEA\xB9\x80", "/p/<text>"),
    ("/a/..%c0%af..%c0%afetc", "/a/..%c0%af..%c0%afetc"),
    ("/ip/203.0.113.5.", "/ip/<ip>."), ("/203.0.113.5.zip", "/<ip>.zip"),
    ("/ip/2001%3Adb8%3A%3A5", "/ip/<ip>"), ("/ip/203%2E0%2E113%2E5", "/ip/<ip>"), ("/ip:2001:db8::5", "/ip:<ip>"),
    ("/p/%D0%98%D0%B2%D0%B0%D0%BD", "/p/<text>"), ("/p/Jos%C3%A9", "/p/Jos<text>"), ("/p/%F0%9F%98%80", "/p/<text>"),
    ("/p/\uae40\ucca0", "/p/<text>"), ("/p/%EA%B9%80123456", "/p/<text><num>"),
    ("/r/abcdefghijKLMNOPQRSTuvwx", "/r/<token>"), ("/wp-content/some-long-plugin-name-here", "/wp-content/some-long-plugin-name-here"),
    ("/a%253Ftoken=abc", "/a"), ("/m/a%2540b.example", "/m/<email>"),
])
def test_path_masks(target, expected):
    assert s.mask_path(target, []) == expected


def test_path_and_agent_are_cut_at_200():
    assert len(s.mask_path("/a.b" * 100, [])) == 200 and len(s.mask_agent("a b " * 100)) == 200


def test_agent_masks():
    version = "Chrome/" + ".".join(["120", "0", "0", "0"])
    assert s.mask_agent(f"X/1.0 ({version}) me@b.example 203.0.113.5") == f"X/1.0 ({version}) <email> <ip>"
    assert s.mask_agent("Bot (+http://203.0.113.5/x)") == "Bot (+http://<ip>/x)"
    assert s.mask_agent("app/" + "a1" * 16) == "app/<token>"
    assert s.mask_agent("seen from 203.0.113.5.") == "seen from <ip>."
    assert s.mask_agent("host-203.0.113.5.example.net") == "host-<ip>.example.net"
    assert s.mask_agent("scan/203.0.113.5") == "scan/<ip>"
    assert s.mask_agent("ip:2001:db8::5") == "ip:<ip>" and s.mask_agent("src 2001:db8::5: x") == "src <ip> x"
    assert s.mask_agent("app user=1234567 tel 010-1234-5678") == "app user=<num> tel <num>"
    assert s.mask_agent("sqlmap/1.7.2#stable") == "sqlmap/1.7.2#stable"
    assert s.mask_agent("-") is None and s.mask_agent("") is None


# --- identity ---

def test_ip_hash():
    a = s.mask_ip("203.0.113.5", KEY)
    assert len(a) == 16 and int(a, 16) >= 0 and a == s.mask_ip("::ffff:203.0.113.5", KEY)
    assert a != s.mask_ip("203.0.113.5", b"x" * 32) and a != s.mask_ip("203.0.113.6", KEY)
    assert s.mask_ip("2001:db8::5", KEY) == s.mask_ip("2001:0DB8:0::5", KEY)
    odd = s.mask_ip("gateway.example", KEY)
    assert len(odd) == 16 and "gateway" not in odd


@pytest.mark.parametrize("user, shown", [("root", "root"), ("kim.personal", "<other>"), ("Root", "<other>"), ("", "<other>")])
def test_usernames(user, shown):
    [raw] = read(f"Failed password for invalid user {user} from 203.0.113.5 port 22 ssh2")
    assert s.clean(raw, 7, KEY, set(), [])["user"] == shown


def test_ssh_event_fields_and_src_known():
    [raw] = read("Failed password for root from ::ffff:203.0.113.5 port 22 ssh2")
    assert s.clean(raw, 7, KEY, {"203.0.113.5"}, []) == {
        "eventID": "7", "eventTime": "2026-12-22T16:02:03+00:00", "source": "sshd", "src": s.mask_ip("203.0.113.5", KEY),
        "src_known": True, "outcome": "failure", "method": "password", "user": "root", "user_valid": True}
    assert s.clean(raw, 7, KEY, set(), [])["src_known"] is False


def test_script_is_python38_and_stdlib_only():
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"), feature_version=(3, 8))
    modules = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    modules |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert modules <= set(sys.stdlib_module_names)
    assert SCRIPT.read_text(encoding="utf-8").isascii()


def test_very_long_text_is_dropped_at_a_boundary_before_masking():
    # A cut in the middle of an address would leave a half that no mask recognises.
    path = "/" + "1234567890" * 199 + "/kim.personal@b.example"
    assert "kim" not in s.mask_path(path, [])
    assert s.mask_path("/" + "x" * 9000, []) == "<long>" and s.mask_agent("x" * 9000) == "<long>"


@pytest.mark.parametrize("stamp", ["23/Foo/2026:01:02:03 +0900", "32/Dec/2026:01:02:03 +0900", "23/Dec/2026", "x"])
def test_bad_web_time_is_unknown(stamp):
    assert s.read_web(f'203.0.113.5 - - [{stamp}] "GET / HTTP/1.1" 200 5 "-" "-"') == (s.UNKNOWN, [])


def test_negative_utc_offset():
    line = web().replace("+0900", "-0330")
    assert s.read_web(line)[1][0]["time"] == datetime(2026, 12, 23, 4, 32, 3, tzinfo=timezone.utc)


CHANGED = "Disconnecting invalid user {} 203.0.113.5 port 5: Change of username or service not allowed: ({},ssh-connection) -> ({},ssh-connection) [preauth]"


def test_text_after_the_address_cannot_spoof_it():
    [r] = read(CHANGED.format("a", "a", "b 192.0.2.1 port 1: c"))
    assert r["ip"] == "203.0.113.5"


@pytest.mark.parametrize("message", [
    CHANGED.format("a", "a", "b 192.0.2.1 port 1: Change of username or service not allowed: z"),
    CHANGED.format(*["a 192.0.2.1 port 1: Change of username or service not allowed: z"] * 2, "b"),
    "Failed publickey for root from 203.0.113.5 port 5 ssh2: RSA-CERT SHA256:x ID y from 192.0.2.1 port 1 ssh2: z (serial 0) CA RSA SHA256:x",
])
def test_undecidable_source_blames_nobody(message):
    [r] = read(message)
    assert r["ip"] == s.AMBIGUOUS and r["outcome"] == "failure"


@pytest.mark.parametrize("message", [
    'pam_succeed_if(sshd:auth): requirement "uid >= 1000" not met by user "root"',
    "pam_env(sshd:session): deprecated reading of user environment enabled", "pam_sss(sshd:auth): x",
    "Timeout before authentication for 203.0.113.5 port 5", "input_userauth_request: invalid user a [preauth]",
    "srclimit_penalise: ipv4: new 203.0.113.5/32 deferred penalty", "Exiting on signal 15", "Nasty PTR record x is set up for y",
])
def test_ordinary_distribution_messages_are_known(message):
    assert s.SshReader(KST).read(ssh(message), MTIME) == (s.PARSED, [])


@pytest.mark.parametrize("text", [":" * 1990 + "g", "%40" * 660, "a@" * 990, "@a" * 990, "a" * 1990, "%" + "25" * 990, "1-" * 990,
                                  "1." * 990, "/" * 1990, "%EA%B9" * 330, "a." * 990, "aA-" * 660, "::ffff:" * 280, "../" * 660])
def test_hostile_text_is_masked_quickly(text):
    start = time.perf_counter()
    s.mask_path("/" + text, ["/api"])
    s.mask_path("/api/" + text, ["/api"])
    s.mask_agent(text)
    s.read_web(web("GET /" + text, agent=text))
    s.SshReader(KST).read(ssh(f"Failed password for {text} from x"), MTIME)
    assert time.perf_counter() - start < 0.5


def test_remote_user_with_a_bracket_is_still_understood():
    line = web().replace("203.0.113.5 - - ", "203.0.113.5 - a [b ")
    assert s.read_web(line)[0] == s.PARSED


def test_web_line_without_a_leading_address_is_not_understood():
    # Some formats start with the host name; taking it as the client would merge every visitor into one source.
    assert s.read_web("shop.example:443 " + web()) == (s.UNKNOWN, []) == s.read_web(web(ip="shop.example"))
