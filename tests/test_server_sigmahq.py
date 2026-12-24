import re
from pathlib import Path

from cdl.server.detect import missing_fields, run_server_detection
from cdl.server.rules import load_server_rules

DIR = Path("rules/server/sigmahq")


def expected_count_from_source():
    return int(re.search(r"^files:\s*(\d+)", (DIR / "SOURCE").read_text(encoding="utf-8"), re.M).group(1))


def test_snapshot_coverage_is_known():
    rules = load_server_rules(DIR, "sigmahq")
    assert len(rules.events) + len(rules.rejected) == 14 == expected_count_from_source()
    assert len(rules.rejected) == 8 and all("keyword" in r.reason for r in rules.rejected)
    assert [r.path.stem for r in rules.events if not missing_fields(r)] == ["web_susp_useragents"]


def test_scanner_user_agent_fires():
    rules = load_server_rules(DIR, "sigmahq")

    def titles(agent):
        event = {"eventID": "1", "eventTime": "2026-12-23T00:00:00+00:00", "source": "webserver", "src": "s",
                 "cs-method": "GET", "cs-uri-stem": "/", "sc-status": 200, "cs-user-agent": agent}
        return len(run_server_detection([event], rules))

    assert titles("sqlmap/1.7") == 1 and titles("Mozilla/5.0") == 0
