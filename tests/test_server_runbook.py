import re
import shlex
from pathlib import Path

from cdl.cli import build_parser
from cdl.lab.secretscan import scan_text
from cdl.server.review import VERDICTS
from tests.test_sanitize import s

TEXT = Path("docs/server-runbook.md").read_text(encoding="utf-8")


def test_runbook_commands_parse():
    commands = re.findall(r"python -m cdl ([^\n`]+)", TEXT)
    assert {c.split()[0] for c in commands} == {"detect-server", "review-server"}
    for c in commands:
        build_parser().parse_args(shlex.split(c))


def test_runbook_sanitize_commands_parse():
    commands = re.findall(r"python3 - (.+?) < server\\sanitize\.py", TEXT)
    assert len(commands) == 2 and "--check" in commands[0] and "--check" not in commands[1]
    for c in commands:
        s._arguments(re.sub(r"<[^>]+>", "/x", c).split())


def test_runbook_has_placeholders_only():
    assert set(re.findall(r"\bssh (\S+) python3", TEXT)) == {"<서버>"} and scan_text(TEXT) == []


def test_runbook_defines_every_verdict():
    assert all(f"**{v}**" in TEXT for v in VERDICTS)
