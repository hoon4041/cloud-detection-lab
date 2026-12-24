from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cdl.server.correlate import Hit, correlate, episodes, group_key
from cdl.server.rules import CorrelationRule

T0 = datetime(2026, 12, 23, tzinfo=timezone.utc)


def rule(type="event_count", count=20, seconds=300, refs=("a",), value_field=None, op="gte", group_by=("src",)):
    return CorrelationRule("k", "t", "medium", "custom", Path("x.yml"), True, type, refs, group_by, seconds, op, count, value_field)


def at(second, seq=0, **fields):
    t = T0 + timedelta(seconds=second)
    return Hit({"src": "s1", **fields}, t, t, seq, 0, 0)


def hits(times, **fields):
    return [at(t, i, **fields) for i, t in enumerate(times)]


def run(times, r=rule()):
    return episodes(correlate(r, [hits(times)]), r.group_by, r.seconds)


def seconds(delta):
    return delta.total_seconds()


def test_threshold_boundary():
    assert run([0] * 19) == []
    assert len(run([0] * 20)) == 1


def test_gt_needs_one_more():
    assert run([0] * 20, rule(op="gt")) == [] and len(run([0] * 21, rule(op="gt"))) == 1


def test_window_includes_exactly_the_timespan():
    assert len(run([0] * 19 + [300])) == 1
    assert run([0] * 19 + [301]) == []


def test_continuous_attack_is_one_alert():
    [e] = run([i * 14 for i in range(100)])
    assert e.events == 100 and seconds(e.end - e.start) == 99 * 14 and e.fields == {"src": "s1"}


def test_quiet_period_starts_a_new_alert():
    assert [e.events for e in run([i * 10 for i in range(20)] + [1000 + i * 10 for i in range(20)])] == [20, 20]


def test_groups_do_not_mix():
    mixed = [at(0, i, src=f"s{i % 2}") for i in range(20)]
    assert correlate(rule(), [mixed]) == []


def test_event_without_group_field_is_not_counted():
    no_src = [Hit({"user": "root"}, T0, T0, i, 0, 0) for i in range(20)]
    assert correlate(rule(), [no_src]) == [] and group_key({"user": "x"}, ("src",)) is None


def test_event_matching_two_refs_counts_once():
    same = hits([0] * 10)
    assert correlate(rule(refs=("a", "b")), [same, same]) == []
    assert len(correlate(rule(refs=("a", "b"), count=10), [same, same])) == 1


VALUES = rule("value_count", count=5, seconds=600, value_field="user")


def test_value_count_counts_distinct_values():
    assert correlate(VALUES, [hits([0] * 20, user="root")]) == []
    assert len(correlate(VALUES, [[at(0, i, user=f"u{i}") for i in range(5)]])) == 1
    # u0 leaves the window before u4 arrives
    late = [at(0, 0, user="u0")] + [at(600, i, user=f"u{i}") for i in (1, 2, 3)] + [at(601, 4, user="u4")]
    assert correlate(VALUES, [late]) == []


def test_value_count_ignores_absent_value():
    [e] = episodes(correlate(VALUES, [[at(0, i, user=f"u{i}") for i in range(5)] + [at(0, 9)]]), ("src",), 600)
    assert e.events == 5


ORDERED = rule("temporal_ordered", count=2, seconds=3600, refs=("a", "b"))


def test_ordered_requires_order():
    assert len(correlate(ORDERED, [[at(0, 0)], [at(10, 1)]])) == 1
    assert correlate(ORDERED, [[at(10, 1)], [at(0, 0)]]) == []


def test_ordered_same_second_uses_log_order():
    assert len(correlate(ORDERED, [[at(0, 0)], [at(0, 1)]])) == 1
    assert correlate(ORDERED, [[at(0, 1)], [at(0, 0)]]) == []


def test_ordered_uses_latest_start():
    assert len(correlate(ORDERED, [[at(0, 0), at(3000, 1)], [at(4000, 2)]])) == 1


def test_one_event_cannot_fill_two_steps():
    assert correlate(ORDERED, [[at(0, 0)], [at(0, 0)]]) == []


def test_three_steps_in_order():
    three = rule("temporal_ordered", count=3, seconds=100, refs=("a", "b", "c"))
    assert len(correlate(three, [[at(0, 0)], [at(50, 1)], [at(100, 2)]])) == 1
    assert correlate(three, [[at(0, 0)], [at(50, 1)], [at(101, 2)]]) == []
    assert correlate(three, [[at(0, 0)], [at(60, 2)], [at(50, 1)]]) == []


def test_repeated_last_step_counts_events_once_each():
    [e] = episodes(correlate(ORDERED, [[at(0, 0)], [at(10, 1), at(20, 2), at(30, 3)]]), ("src",), 3600)
    assert e.events == 3 and seconds(e.start - T0) == 0 and seconds(e.end - T0) == 30


@pytest.mark.parametrize("failures, success, fires", [(5, 3600, True), (5, 3601, False), (4, 10, False)])
def test_chained_count_then_event(failures, success, fires):
    counted = correlate(rule(count=5, seconds=3600), [hits([0] * failures)])
    assert bool(correlate(ORDERED, [counted, [at(success, 99)]])) is fires


def test_no_group_by_counts_everything_together():
    r = rule(group_by=())
    [e] = episodes(correlate(r, [[at(0, i, src=f"s{i}") for i in range(20)]]), (), 300)
    assert e.events == 20 and e.fields == {}
