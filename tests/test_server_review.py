import csv
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cdl.cli import main
from cdl.server.detect import ServerAlert
from cdl.server.review import render_review, sample_alerts, sample_missed, write_csv
from tests.test_server_detect import write_events

RULES_DIR = str(Path("rules/server").resolve())
T0 = datetime(2026, 12, 23, tzinfo=timezone.utc)


def alert(i, title="A", src="s1", length=0):
    start = T0 + timedelta(seconds=i)
    return ServerAlert(title, title, "custom", "low", {"src": src}, start, start + timedelta(seconds=length), 1)


def event(i, source="sshd", src="s1", **fields):
    fields = fields or ({"outcome": "failure", "method": "password", "user": "root"} if source == "sshd" else
                        {"cs-method": "GET", "cs-uri-stem": f"/x{i}", "sc-status": 404})
    return {"eventID": f"{source}{i}", "eventTime": (T0 + timedelta(seconds=i)).isoformat(), "source": source, "src": src, **fields}


def test_all_alerts_when_under_limit():
    alerts = [alert(i) for i in range(100)]
    assert sample_alerts(alerts) == alerts


def test_large_sets_are_split_by_rule():
    alerts = [alert(i, t) for t, n in (("A", 500), ("B", 30), ("C", 5)) for i in range(n)]
    picked = sample_alerts(alerts)
    assert Counter(a.rule_title for a in picked) == {"A": 65, "B": 30, "C": 5} and len(set(map(repr, picked))) == 100


def test_sampling_is_repeatable():
    alerts, events = [alert(i) for i in range(500)], [event(i, src="s2") for i in range(500)]
    assert sample_alerts(alerts) == sample_alerts(alerts) != alerts[:100]
    assert sample_missed(events, alerts) == sample_missed(events, alerts) != events[:100]
    assert len(sample_missed(events, alerts)) == 100


def test_missed_excludes_alerted_periods():
    events = [event(9), event(10), event(20), event(21), event(15, src="s2"), event(30, "webserver"),
              event(31, "webserver", **{"sc-status": 200}), event(32, "webserver", **{"sc-status": 500}),
              event(33, outcome="success")]
    got = sample_missed(events, [alert(10, length=10)])
    assert [e["eventID"] for e in got] == ["sshd9", "sshd21", "sshd15", "webserver30"]


def test_csv_cells_cannot_become_formulas(tmp_path):
    write_csv(tmp_path / "a.csv", ["h"], [["=1+1"], ["+x"], ["-x"], ["@x"], ["\t=x"], ["GET /a"], ["한글"]])
    text = (tmp_path / "a.csv").read_bytes()
    assert text.startswith(b"\xef\xbb\xbf")
    rows = list(csv.reader(text.decode("utf-8-sig").splitlines()))
    assert [r[0] for r in rows] == ["h", "'=1+1", "'+x", "'-x", "'@x", "'\t=x", "GET /a", "한글"]


@pytest.fixture
def lab(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    agent = {"cs-user-agent": "=cmd|x"}
    events = [event(i, "webserver", src="visitor", **{"cs-method": "GET", "cs-uri-stem": "/", "sc-status": 200}) for i in range(9)]
    events += [event(10, "webserver", src="visitor", **{"cs-method": "GET", "cs-uri-stem": "/.env", "sc-status": 200, **agent}),
               event(5000, src="other", outcome="failure", method="none", user="root", src_known=True)]
    write_events(tmp_path / "data/server/events.jsonl", events)
    assert main(["detect-server", "--ruleset", "custom", "--rules-dir", RULES_DIR]) == 0
    capsys.readouterr()
    return tmp_path / "data/server"


def sample():
    return main(["review-server", "--sample", "--rules-dir", RULES_DIR])


def score():
    return main(["review-server", "--score", "--reviewers", "1", "--rules-dir", RULES_DIR])


def read(path):
    return list(csv.DictReader(path.read_text(encoding="utf-8-sig").splitlines()))


def fill(path, encoding="utf-8-sig", **values):
    rows = [{**r, **values} for r in read(path)]
    with path.open("w", encoding=encoding, newline="") as f:
        w = csv.DictWriter(f, rows[0].keys())
        w.writeheader()
        w.writerows(rows)


def test_sample_shows_the_events_that_matched(lab):
    assert sample() == 0
    rows = read(lab / "review_alerts.csv")
    assert {r["rule"] for r in rows} == {"Request for a sensitive path", "Sensitive path answered with 200"}
    assert all("GET /.env 200" in r["examples"] and "GET / 200" not in r["examples"] for r in rows)
    assert all(r["verdict"] == r["fallback_page"] == "" and r["src"] == "visitor" for r in rows)
    [missed] = read(lab / "review_missed.csv")
    assert (missed["source"], missed["src"], missed["src_known"]) == ("sshd", "other", "y") and "root" in missed["detail"]


def test_sample_does_not_overwrite(lab, capsys):
    assert sample() == 0
    before = (lab / "review_alerts.csv").read_bytes()
    fill(lab / "review_missed.csv", verdict="정상")
    (lab / "review_alerts.csv").unlink()
    kept = (lab / "review_missed.csv").read_bytes()
    assert sample() == 1 and "already exists" in capsys.readouterr().out
    assert (lab / "review_missed.csv").read_bytes() == kept and not (lab / "review_alerts.csv").exists() and before


def test_score_requires_every_verdict(lab, capsys):
    assert score() == 1  # nothing sampled yet
    sample()
    fill(lab / "review_alerts.csv", verdict="공격 시도")
    capsys.readouterr()
    assert score() == 1
    assert "review_missed.csv: 2" in capsys.readouterr().out
    fill(lab / "review_missed.csv", verdict="아마 공격")
    assert score() == 1


@pytest.mark.parametrize("encoding", ["utf-8-sig", "cp949"])  # Excel on Korean Windows saves CSV as cp949
def test_score_prints_no_individual_data(lab, capsys, encoding):
    sample()
    fill(lab / "review_alerts.csv", encoding, verdict=" 공격 시도 ", fallback_page="Y")
    fill(lab / "review_missed.csv", encoding, verdict="정상")
    capsys.readouterr()
    assert score() == 0
    out = capsys.readouterr().out
    assert "| Request for a sensitive path | 1 | 1 | 1 | 0 | 0 | 100% (1/1) |" in out
    assert "| SSH brute force from one source | 0 | 0 | 0 | 0 | 0 | - |" in out
    assert "확인한 사람: 1명" in out and "탐지율이 아닙니다" in out
    assert not any(x in out for x in ("visitor", "other", ".env", "2026", "cmd"))


def rows(rule, **counts):
    names = {"attack": "공격 시도", "normal": "정상", "unsure": "모르겠음"}
    return [{"rule": rule, "verdict": names[k], "fallback_page": ""} for k, n in counts.items() for _ in range(n)]


def test_score_table():
    text = render_review(rows("A", attack=6, normal=2, unsure=2) + rows("B", unsure=3), [], {"A": 40, "B": 3}, 2)
    assert "| A | 40 | 10 | 6 | 2 | 2 | 75% (6/8) |" in text and "| B | 3 | 3 | 0 | 0 | 3 | - |" in text
    assert "확인한 사람: 2명" in text


def test_fallback_pages_are_counted():
    data = rows("A", normal=3)
    data[0]["fallback_page"] = data[1]["fallback_page"] = "y"
    assert "모든 경로에 200을 주는 화면 때문에 울린 경보: 2건" in render_review(data, [], {"A": 3}, 1)


def test_sample_needs_alerts_first(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    write_events(tmp_path / "data/server/events.jsonl", [event(0)])
    assert sample() == 1 and "detect-server" in capsys.readouterr().out


def test_score_accepts_rows_without_trailing_empty_cells(lab, capsys):
    # Spreadsheet programs may drop empty cells at the end of a row.
    sample()
    for name in ("review_alerts.csv", "review_missed.csv"):
        fill(lab / name, verdict="정상")
        path = lab / name
        path.write_text(path.read_text(encoding="utf-8-sig").replace("정상,", "정상"), encoding="utf-8")
    capsys.readouterr()
    assert score() == 0 and "0건" in capsys.readouterr().out
