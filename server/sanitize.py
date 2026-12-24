"""Print pseudonymised SSH and web access events as JSON lines. Reads logs only; writes nothing on the server.

Runs from standard input, so nothing has to be installed or copied:
    ssh <server> python3 - --check --ssh-log FILE --web-log FILE --service-prefix /p < server/sanitize.py

Python 3.8+, standard library only. Messages are plain ASCII and never contain log text.
"""

import argparse
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import posixpath
import re
import secrets
import sys
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from urllib.parse import unquote

UNRELATED, PARSED, UNKNOWN = "unrelated", "parsed", "unknown"

COMMON_USERS = set("""
    root admin administrator user test testuser guest demo support operator backup dev developer deploy sysadmin
    server web webmaster www www-data ftp ftpuser git jenkins docker ansible vagrant ubuntu debian centos ec2-user pi
    oracle postgres mysql mongodb redis elastic hadoop spark nginx apache tomcat nagios zabbix minecraft steam
""".split())
HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "PROPFIND"}
AUTH_METHODS = {"password": "password", "publickey": "publickey", "none": "none",
                "keyboard-interactive/pam": "keyboard-interactive", "keyboard-interactive": "keyboard-interactive"}
MIN_PARSED = 0.95
MAX_TEXT = 200
MAX_INPUT = 2000  # longer paths and agents are cut before masking, so hostile lines cannot slow the server down

HEAD = re.compile(r"^(\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) \S+ ([\w.\-/()]+)(?:\[\d+\])?: (.*)$")
SSH_PROGRAMS = {"sshd", "sshd-session", "sshd-auth"}
REPEATED = re.compile(r"^message repeated (\d{1,5}) times: \[ (.*)\]$")
# User names are attacker-controlled and may contain " from 192.0.2.1 port 1", so the greedy (.*) must take the last one.
FAILED = re.compile(r"^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?(?:: .*)?$")
ACCEPTED = re.compile(r"^Accepted (\S+) for (.*) from (\S+) port (\d+)(?: ssh2)?(?:: .*)?$")
CLOSED = re.compile(r"^(?:Connection (?:closed|reset) by|Disconnected from|Disconnecting) (authenticating|invalid) user "
                    r"(.*) (\S+) port (\d+)(?:: .*)?(?: \[preauth\])?$")
# In these two cases text chosen by the client follows the real address, so the last address may be a fake.
CHANGED_USER = ": Change of username or service not allowed: "
SOURCE = re.compile(r" from \S+ port \d+")
AMBIGUOUS = "ambiguous"  # stands in for a source that cannot be told apart from a fake; hashed like any other
KNOWN_MESSAGES = (
    "Invalid user ", "Connection closed by ", "Connection reset by ", "Connection from ", "Disconnected from ",
    "Disconnecting ", "Received disconnect from ", "Received signal ", "Server listening on ", "pam_", "PAM ",
    "Postponed ", "Unable to negotiate with ", "Bad protocol version identification ",
    "Did not receive identification string from ", "kex_exchange_identification: ", "kex_protocol_error: ",
    "banner exchange: ", "ssh_dispatch_run_fatal: ", "error: ", "fatal: ", "Starting session: ", "Close session: ",
    "User child is on pid ", "Transferred: ", "Timeout, client not responding", "Protocol major versions differ",
    "reverse mapping checking getaddrinfo ", "Address ", "Authentication refused: ", "userauth_pubkey: ", "User ",
    "drop connection ", "beginning MaxStartups", "exited MaxStartups", "subsystem request for ",
    "Timeout before authentication for ", "input_userauth_request: ", "srclimit_penalise: ", "Exiting on signal ",
    "Nasty PTR record ",
)

WEB = re.compile(r'^(\S+) \S+ .*? \[([^\[\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (?:\d+|-)'
                 r'(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?')
REQUEST = re.compile(r"^([A-Z]+) (.*?)(?: HTTP/\d(?:\.\d)?)?$")

SCHEME_AND_HOST = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*")
ESCAPED_ESCAPE = re.compile(r"%(?:25)+(?=[0-9A-Fa-f]{2})")  # %2540 -> %40
ESCAPED_PLAIN = re.compile(r"%(2[DdEe]|3[0-9Aa]|4[0-9A-Fa-f]|5[0-9AaFf]|6[1-9A-Fa-f]|7[0-9AaEe])")  # letters, digits and . : @ - _ ~
PARAMETERS = re.compile(r"[?#;&]|%3[FfBb]|%26|%23")  # everything from here on can hold tokens
HIDDEN_NAMES = {n.lower(): n for n in ("..", ".git", ".aws", ".ssh", ".svn", ".htpasswd", ".htaccess", ".DS_Store")}
# Names in other scripts: UTF-8 percent-encoded, escaped by nginx, or raw. Overlong bytes such as %c0%af stay: they are attacks.
_CONT = "%[89ABab][0-9A-Fa-f]"
NON_LATIN = re.compile(r"(?:%(?:[Cc][2-9A-Fa-f]|[Dd][0-9A-Fa-f])" + _CONT + "|%[Ee][0-9A-Fa-f](?:" + _CONT + "){2}"
                       + "|%[Ff][0-4](?:" + _CONT + r"){3}|\\x[89A-Fa-f][0-9A-Fa-f]|[^\x00-\x7f])+")
UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}")
# One plain run per candidate and a check in Python: nested repeats would take seconds on hostile lines.
WORD = re.compile(r"[^/\s()<>,;=:\"']+")
COLON_RUN = re.compile(r"[0-9A-Fa-f:]{5,}")
IPV4 = re.compile(r"(?<!\d)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\d)(?!\.\d)")
BROWSERS = ("Chrome", "Chromium", "CriOS", "Edg", "EdgA", "EdgiOS", "OPR", "Version", "Whale", "SamsungBrowser", "Electron")
IPV4_NOT_VERSION = re.compile("".join("(?<!%s/)" % b for b in BROWSERS) + IPV4.pattern)
TOKEN = (r"(?<![\w-])(?:(?=[\w-]*\d)(?=[\w-]*[A-Za-z])|(?=[\w-]*[a-z])(?=[\w-]*[A-Z]))[\w-]{%d,}")
PATH_TOKEN, AGENT_TOKEN = re.compile(TOKEN % 20, re.ASCII), re.compile(TOKEN % 32, re.ASCII)
PATH_NUMBER = re.compile(r"\d(?:[-. ]?\d){5,}")  # ids and phone numbers, with or without separators
AGENT_NUMBER = re.compile(r"\d(?:[- ]?\d){5,}")  # dots stay, or every browser version would go


def parse_time(text, mtime, tz=None):
    """Aware UTC time. Classic syslog has no year: use the file's, or the year before if that is in the future."""
    if text[0].isdigit():
        time = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if time.tzinfo is None:
            time = _localize(time, tz)
        return time.astimezone(timezone.utc)
    year = mtime.astimezone(tz).year
    for candidate in (year, year - 1):
        try:
            time = datetime.strptime("%d %s" % (candidate, text), "%Y %b %d %H:%M:%S")
        except ValueError:  # 29 February of another year
            continue
        time = _localize(time, tz).astimezone(timezone.utc)
        if time <= mtime + timedelta(days=1):
            return time
    raise ValueError("no matching year")


def _localize(naive, tz):
    return naive.replace(tzinfo=tz) if tz else naive.astimezone()


class SshReader:
    """Turns sshd lines into login attempts. Use a new one per pass: it remembers connections already counted."""

    def __init__(self, tz=None):
        self.tz = tz
        self.counted = OrderedDict()

    def read(self, line, mtime):
        head = HEAD.match(line)
        if not head:
            return (UNKNOWN if "sshd" in line else UNRELATED), []
        stamp, program, message = head.groups()
        if program not in SSH_PROGRAMS:
            return UNRELATED, []
        try:
            time = parse_time(stamp, mtime, self.tz)
        except ValueError:
            return UNKNOWN, []
        times = 1
        repeated = REPEATED.match(message)
        if repeated:
            times, message = int(repeated.group(1)), repeated.group(2)
        message, ambiguous = _before_client_text(message)
        attempt = self._attempt(message)
        if attempt:
            if ambiguous:
                attempt["ip"] = AMBIGUOUS
            return PARSED, [dict(attempt, time=time) for _ in range(times)]
        known = FAILED.match(message) or CLOSED.match(message) or message.startswith(KNOWN_MESSAGES)
        return (PARSED if known else UNKNOWN), []

    def _attempt(self, message):
        failed = FAILED.match(message)
        if failed:
            method, invalid, user, ip, port = failed.groups()
            if method == "none":  # not a guess yet; the closing line counts it if nothing else follows
                return None
            self.counted[(ip, port)] = True
            if len(self.counted) > 10000:
                self.counted.popitem(last=False)
            return _login(ip, "failure", method, user, not invalid)
        accepted = ACCEPTED.match(message)
        if accepted:
            method, user, ip, port = accepted.groups()
            return _login(ip, "success", method, user, True)
        closed = CLOSED.match(message)
        if closed:
            kind, user, ip, port = closed.groups()
            # With password logins disabled this is the only trace of an attempt.
            if self.counted.pop((ip, port), None) is None:
                return _login(ip, "failure", "none", user, kind != "invalid")
        return None


def _before_client_text(message):
    """(message without client text after the address, whether the real address is still unclear)"""
    if message.startswith("Disconnecting "):
        parts = message.split(CHANGED_USER)
        return parts[0], len(parts) > 2
    return message, "-CERT " in message and len(SOURCE.findall(message)) > 1  # certificates carry a free-text id


def _login(ip, outcome, method, user, valid):
    return {"ip": ip, "outcome": outcome, "method": AUTH_METHODS.get(method, "other"), "user": user, "user_valid": valid}


MONTHS = {m: "%02d" % i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def _web_time(s):
    """23/Dec/2026:01:02:03 +0900. Several times faster than strptime, which would dominate the run time."""
    iso = "%s-%s-%sT%s%s:%s" % (s[7:11], MONTHS.get(s[3:6], "?"), s[:2], s[12:20], s[21:24], s[24:])
    return datetime.fromisoformat(iso).astimezone(timezone.utc)


def read_web(line):
    match = WEB.match(line)
    if not match:
        return UNKNOWN, []
    ip, stamp, request, status, _referer, agent = match.groups()
    if parse_ip(ip) is None:  # a format that starts with something else, such as the host name
        return UNKNOWN, []
    try:
        time = _web_time(stamp)
    except ValueError:
        return UNKNOWN, []
    return PARSED, [{"time": time, "ip": ip, "request": request, "status": int(status), "agent": agent or ""}]


@lru_cache(maxsize=4096)
def parse_ip(text):
    try:
        ip = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def normal_ip(text):
    return str(parse_ip(text) or text.lower())


@lru_cache(maxsize=4096)
def mask_ip(ip, key):
    return hmac.new(key, normal_ip(ip).encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]


def _shorten(text, boundary):
    if len(text) <= MAX_INPUT:
        return text
    cut = text.rfind(boundary, 0, MAX_INPUT)
    return text[:cut] if cut > 0 else "<long>"


def _mask_email(match):
    return "<email>" if "@" in match.group(0)[1:] else match.group(0)


def _mask_ipv6(match):
    run = match.group(0)
    if run.count(":") < 2 or sum(1 for part in run.split(":") if part) < 2:
        return run
    return (":" if run[0] == ":" and run[1] != ":" else "") + "<ip>"


def _mask_common(text, ipv4):
    text = UUID.sub("<uuid>", NON_LATIN.sub("<text>", text))
    return COLON_RUN.sub(_mask_ipv6, ipv4.sub("<ip>", WORD.sub(_mask_email, text)))


def _under_prefix(path, prefix):
    """The path cut down to the prefix, or None if it is not a service path. Compares what the web server would serve."""
    plain = re.sub("/+", "/", unquote(path))
    served = posixpath.normpath(plain)
    base = posixpath.normpath("/" + unquote(prefix).strip("/")).rstrip("/")

    def inside(p):
        return (p.lower() + "/").startswith(base.lower() + "/")

    if inside(served):
        # Only known names are kept below the prefix: anything else could be a nickname.
        parts = plain.split("/")
        for i, part in enumerate(parts):
            name = ".env" if part.lower().startswith(".env") else HIDDEN_NAMES.get(part.lower())
            if name:
                direct = "/".join(parts[:i]).lower() == base.lower()
                return base + ("/" if direct else "/*/") + name + ("/*" if i < len(parts) - 1 else "")
        return base + "/*"
    if inside(plain):  # /api/user/x/../../../etc/passwd leaves the service
        return base + "/.." + served
    return None


def _plain_escape(match):
    return chr(int(match.group(1), 16))


def mask_path(target, prefixes):
    absolute = SCHEME_AND_HOST.match(target)
    path = target[absolute.end():] if absolute else target
    path = PARAMETERS.split(ESCAPED_PLAIN.sub(_plain_escape, ESCAPED_ESCAPE.sub("%", path)), 1)[0]
    if absolute and not path:
        path = "/"
    if not path.startswith("/"):
        return None
    path = _shorten(path, "/")
    for prefix in prefixes:
        short = _under_prefix(path, prefix)
        if short is not None:
            path = short
            break
    path = _mask_common(path, IPV4)
    return PATH_NUMBER.sub("<num>", PATH_TOKEN.sub("<token>", path))[:MAX_TEXT]


def mask_agent(agent):
    if agent in ("", "-"):
        return None
    agent = _mask_common(_shorten(agent, " "), IPV4_NOT_VERSION)
    return AGENT_NUMBER.sub("<num>", AGENT_TOKEN.sub("<token>", agent))[:MAX_TEXT]


def clean(raw, number, key, known, prefixes):
    """The only way out: every field that leaves the server is listed here."""
    event = {"eventID": str(number), "eventTime": raw["time"].isoformat(), "source": "sshd" if "outcome" in raw else "webserver",
             "src": mask_ip(raw["ip"], key), "src_known": normal_ip(raw["ip"]) in known}
    if "outcome" in raw:
        event.update(outcome=raw["outcome"], method=raw["method"], user_valid=raw["user_valid"],
                     user=raw["user"] if raw["user"] in COMMON_USERS else "<other>")
        return event
    request = REQUEST.match(raw["request"])
    path = mask_path(request.group(2), prefixes) if request else None
    agent = mask_agent(raw["agent"])
    if request:
        event["cs-method"] = request.group(1) if request.group(1) in HTTP_METHODS else "<other>"
    if path:
        event["cs-uri-stem"] = path
    event["sc-status"] = raw["status"]
    if agent:
        event["cs-user-agent"] = agent
    return event


# Written as numbers: ip.is_private would also count the documentation ranges used in tests.
PRIVATE_NETS = [ipaddress.ip_network(n) for n in
                ((10 << 24, 8), ((172 << 24) + (16 << 16), 12), ((192 << 24) + (168 << 16), 16), ((100 << 24) + (64 << 16), 10),
                 ((169 << 24) + (254 << 16), 16), (0xfc << 120, 7), (0xfe80 << 112, 10))]


@lru_cache(maxsize=4096)
def is_private(text):
    ip = parse_ip(text)
    return ip is not None and (ip.is_loopback or any(ip in net for net in PRIVATE_NETS if net.version == ip.version))


def read_lines(path):
    """(line, modification time of the file) for every non-empty line of a plain or gzip log."""
    mtime = datetime.fromtimestamp(os.stat(path).st_mtime, timezone.utc)
    with open(path, "rb") as f:
        packed = f.read(2) == b"\x1f\x8b"
        f.seek(0)
        for raw in (gzip.GzipFile(fileobj=f) if packed else f):
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line.strip():
                yield line, mtime


class Source:
    def __init__(self, name, paths, tz):
        unique = {os.path.realpath(p): p for p in paths}
        self.name, self.tz = name, tz
        self.paths = sorted(unique.values(), key=lambda p: os.stat(p).st_mtime)  # rotated files, oldest first
        self.lines = self.parsed = self.unknown = self.records = self.private = 0
        self.sources = Counter()

    def read(self):
        reader = SshReader(self.tz)
        for path in self.paths:
            for line, mtime in read_lines(path):
                yield reader.read(line, mtime) if self.name == "ssh" else read_web(line)

    def survey(self, known):
        for status, records in self.read():
            self.lines += 1
            self.parsed += status == PARSED
            self.unknown += status == UNKNOWN
            for r in records:
                self.records += 1
                self.private += is_private(r["ip"])
                self.sources[normal_ip(r["ip"])] += 1
                if r.get("outcome") == "success" and r["method"] == "publickey":
                    known.add(normal_ip(r["ip"]))

    @property
    def relevant(self):
        return self.parsed + self.unknown

    def good_enough(self):
        return self.relevant > 0 and self.parsed >= MIN_PARSED * self.relevant

    def summary(self):
        return "%s files=%d lines=%d relevant=%d parsed=%s private_src=%s top_src=%s" % (
            self.name, len(self.paths), self.lines, self.relevant,
            _percent(self.parsed, self.relevant), _percent(self.private, self.records),
            _percent(max(self.sources.values(), default=0), self.records))


def _percent(part, whole):
    tenths = 1000 * part // whole if whole else 0  # rounded down, so 94.99% never reads as 95.0%
    return "%d.%d%%" % (tenths // 10, tenths % 10)


def _arguments(argv):
    parser = argparse.ArgumentParser(prog="sanitize.py")
    parser.add_argument("--ssh-log", nargs="+", default=[], metavar="FILE")
    parser.add_argument("--web-log", nargs="+", default=[], metavar="FILE")
    parser.add_argument("--service-prefix", action="append", default=[], metavar="/PATH",
                        help="paths of the service itself; everything below is cut to /PATH/*")
    parser.add_argument("--no-service-prefix", action="store_true", help="no web path can contain personal data")
    parser.add_argument("--check", action="store_true", help="print counts only")
    args = parser.parse_args(argv)
    if not (args.ssh_log or args.web_log):
        parser.error("give --ssh-log or --web-log")
    if args.web_log and bool(args.service_prefix) == args.no_service_prefix:
        parser.error("--web-log needs either --service-prefix or --no-service-prefix")
    if any(not p.startswith("/") for p in args.service_prefix):
        parser.error("--service-prefix must start with /")
    return args


def main(argv, out, err, key=None, tz=None):
    """0: done, 2: arguments or files, 3: too many lines were not understood. Prints no events unless 0."""
    if sys.version_info < (3, 8):
        err.write("Python 3.8 or newer is needed\n")
        return 2
    try:
        args = _arguments(argv)
    except SystemExit as stop:
        return 2 if stop.code else 0
    for path in args.ssh_log + args.web_log:
        try:
            with open(path, "rb") as f:
                f.read(1)
        except OSError as exc:
            err.write("cannot read %s: %s\n" % (ascii(path), type(exc).__name__))
            return 2
    try:
        return _run(args, out, err, key or secrets.token_bytes(32), tz)
    except Exception as exc:  # the text of an exception can contain log lines, so only its type is shown
        err.write("stopped: %s\n" % type(exc).__name__)
        return 2


def _run(args, out, err, key, tz):
    sources = [Source(name, paths, tz) for name, paths in (("ssh", args.ssh_log), ("web", args.web_log)) if paths]
    known = set()
    for source in sources:
        source.survey(known)
    ok = all(source.good_enough() for source in sources)
    for source in sources:
        (out if args.check and ok else err).write(source.summary() + "\n")
        if source.name == "web" and source.private * 2 > source.records:
            err.write("warning: most web sources are private addresses; a proxy may hide the real clients\n")
    if not ok:
        err.write("stopped: under 95% of the relevant lines were understood, or there were none\n")
        return 3
    if args.check:
        return 0
    number = 0
    for source in sources:
        for _, records in source.read():
            for raw in records:
                number += 1
                out.write(json.dumps(clean(raw, number, key, known, args.service_prefix), ensure_ascii=True) + "\n")
    out.write(json.dumps({"end": True, "events": number}) + "\n")  # lets the reader notice a cut transfer
    return 0


if __name__ == "__main__":
    if hasattr(os, "nice"):
        os.nice(10)
    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))
