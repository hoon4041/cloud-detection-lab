"""Sigma correlations over sliding time windows, and grouping of repeated hits into episodes."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

from cdl.server.rules import CorrelationRule


@dataclass(frozen=True)
class Hit:
    """A moment when a rule was satisfied."""

    fields: dict  # the event itself, or {group-by name: value} for a correlation
    start: datetime
    end: datetime  # time of the completing event; a chained rule sees the hit at this time
    seq: int  # position of the completing event in the time-sorted log
    first: int  # first and last position among the counted hits of the same group
    last: int


@dataclass(frozen=True)
class Episode:
    fields: dict
    start: datetime
    end: datetime
    events: int


def group_key(fields: dict, names: tuple[str, ...]) -> tuple[str, ...] | None:
    values = [fields.get(n) for n in names]
    return None if any(v is None for v in values) else tuple(str(v) for v in values)


def correlate(rule: CorrelationRule, inputs: list[list[Hit]]) -> list[Hit]:
    """inputs[i] holds the hits of rule.refs[i]."""
    return _ordered(rule, inputs) if rule.type == "temporal_ordered" else _count(rule, inputs)


def _count(rule: CorrelationRule, inputs: list[list[Hit]]) -> list[Hit]:
    unique = {h.seq: h for hits in inputs for h in hits}  # one event can match several referenced rules
    span, need = timedelta(seconds=rule.seconds), rule.count + (rule.op == "gt")
    windows: dict[tuple, deque[tuple[Hit, str]]] = defaultdict(deque)
    values: dict[tuple, Counter] = defaultdict(Counter)
    positions: Counter = Counter()
    out = []
    for h in sorted(unique.values(), key=lambda h: (h.end, h.seq)):
        key = group_key(h.fields, rule.group_by)
        value = "" if rule.value_field is None else h.fields.get(rule.value_field)
        if key is None or value is None:
            continue
        window, seen = windows[key], values[key]
        window.append((h, value))
        seen[value] += 1
        positions[key] += 1
        while h.end - window[0][0].end > span:
            old = window.popleft()[1]
            seen[old] -= 1
            if not seen[old]:
                del seen[old]
        if (len(window) if rule.value_field is None else len(seen)) >= need:
            last = positions[key] - 1
            out.append(Hit(dict(zip(rule.group_by, key)), window[0][0].start, h.end, h.seq, last - len(window) + 1, last))
    return out


def _ordered(rule: CorrelationRule, inputs: list[list[Hit]]) -> list[Hit]:
    span = timedelta(seconds=rule.seconds)
    # Later steps first at the same event, so one event cannot complete two steps.
    steps = sorted(((h, i) for i, hits in enumerate(inputs) for h in hits), key=lambda x: (x[0].end, x[0].seq, -x[1]))
    best: dict[tuple, list[Hit | None]] = defaultdict(lambda: [None] * len(inputs))  # latest first step per progress
    emitted: Counter = Counter()
    out = []
    for h, i in steps:
        key = group_key(h.fields, rule.group_by)
        if key is None:
            continue
        chain = best[key]
        origin = h if i == 0 else chain[i - 1]
        if origin is None or h.end - origin.end > span:
            continue
        chain[i] = origin
        if i == len(inputs) - 1:
            out.append(Hit(dict(zip(rule.group_by, key)), origin.start, h.end, h.seq, emitted[key], emitted[key]))
            emitted[key] += 1
    return out


def episodes(hits: list[Hit], names: tuple[str, ...], quiet_seconds: int) -> list[Episode]:
    """Merge hits of one group until it has been quiet for longer than quiet_seconds."""
    quiet = timedelta(seconds=quiet_seconds)
    runs: dict[tuple, list[list[Hit]]] = defaultdict(list)
    for h in sorted(hits, key=lambda h: (h.end, h.seq)):
        group = runs[group_key(h.fields, names) or ()]
        if group and h.end - group[-1][-1].end <= quiet:
            group[-1].append(h)
        else:
            group.append([h])
    out = [Episode({n: v for n, v in zip(names, key)}, min(h.start for h in run), run[-1].end, run[-1].last - run[0].first + 1)
           for key, group in runs.items() for run in group]
    return sorted(out, key=lambda e: (e.start, e.end))
