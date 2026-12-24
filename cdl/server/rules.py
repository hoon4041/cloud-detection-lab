"""Load Sigma rules for sanitized server logs, including correlation rules.

Rules under base/ are building blocks: correlations can reference them, but they never alert on their own.
The folder decides this, not Sigma's `generate` flag.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from sigma.correlations import SigmaCorrelationCondition, SigmaCorrelationRule
from sigma.rule import SigmaRule

from cdl.engine.match import condition_trees
from cdl.engine.rules import Rejected, unsupported_feature

SOURCES = {(None, "linux", "sshd"): "sshd", ("webserver", None, None): "webserver"}  # (category, product, service)
CORRELATION_TYPES = {"event_count", "value_count", "temporal_ordered"}


@dataclass(frozen=True)
class EventRule:
    key: str  # Sigma id, else name, else file name
    title: str
    level: str
    ruleset: str
    path: Path
    alerts: bool
    source: str
    trees: list
    fields: frozenset[str]


@dataclass(frozen=True)
class CorrelationRule:
    key: str
    title: str
    level: str
    ruleset: str
    path: Path
    alerts: bool
    type: str
    refs: tuple[str, ...]  # as written in the file until load_server_rules resolves them to keys
    group_by: tuple[str, ...]
    seconds: int
    op: str
    count: int
    value_field: str | None


@dataclass
class ServerRules:
    events: list[EventRule]
    correlations: list[CorrelationRule]  # a rule always comes after the rules it references
    rejected: list[Rejected]


class _Unsupported(Exception):
    pass


def _field_names(trees: list) -> frozenset[str]:
    names, stack = set(), list(trees)
    while stack:
        node = stack.pop()
        if hasattr(node, "args"):
            stack.extend(node.args)
        else:
            names.add(node.field)
    return frozenset(names)


def _common(rule: SigmaRule | SigmaCorrelationRule, path: Path, ruleset: str) -> dict:
    return {"key": str(rule.id or rule.name or path.stem), "title": rule.title, "ruleset": ruleset, "path": path,
            "level": rule.level.name.lower() if rule.level else "informational", "alerts": path.parent.name != "base"}


def _event_rule(rule: SigmaRule, path: Path, ruleset: str) -> EventRule:
    ls = rule.logsource
    source = SOURCES.get((ls.category, ls.product, ls.service))
    if source is None:
        raise _Unsupported("logsource " + "/".join(x for x in (ls.category, ls.product, ls.service) if x)
                           + " is not a server log")
    trees = condition_trees(rule)
    if reason := unsupported_feature(rule, trees):
        raise _Unsupported(reason)
    return EventRule(**_common(rule, path, ruleset), source=source, trees=trees, fields=_field_names(trees))


def _correlation_rule(rule: SigmaCorrelationRule, path: Path, ruleset: str) -> CorrelationRule:
    kind, cond = rule.type.name.lower(), rule.condition
    if kind not in CORRELATION_TYPES:
        raise _Unsupported(f"unsupported correlation type '{kind}'")
    if len(rule.aliases):
        raise _Unsupported("correlation aliases are not supported")
    if not isinstance(cond, SigmaCorrelationCondition):
        raise _Unsupported("extended correlation condition is not supported")
    op = cond.op.name.lower()
    if op not in ("gte", "gt"):
        raise _Unsupported(f"unsupported correlation operator '{op}'")
    if kind == "temporal_ordered" and (op, cond.count) != ("gte", len(rule.rules)):
        raise _Unsupported("temporal_ordered with its own condition is not supported")
    if kind == "value_count" and not isinstance(cond.fieldref, str):
        raise _Unsupported("value_count needs exactly one field")
    return CorrelationRule(**_common(rule, path, ruleset), type=kind, refs=tuple(r.reference for r in rule.rules),
                           group_by=tuple(rule.group_by or ()), seconds=rule.timespan.seconds, op=op, count=cond.count,
                           value_field=cond.fieldref if kind == "value_count" else None)


def load_server_rules(dir: Path, ruleset: str) -> ServerRules:
    rules = ServerRules([], [], [])
    waiting: list[CorrelationRule] = []
    keys: dict[str, str] = {}  # every name and id -> key of the rule that owns it
    dead: set[str] = set()     # keys of rejected rules
    for path in sorted(Path(dir).glob("base/*.yml")) + sorted(Path(dir).glob("*.yml")):
        names: list[str] = []
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise TypeError("not a mapping")
            names = [str(data[k]) for k in ("id", "name") if data.get(k)]
            if taken := [n for n in names or [path.stem] if n in keys]:
                rules.rejected.append(Rejected(path, f"duplicate name or id '{taken[0]}'"))
                continue
            if "correlation" in data:
                rule = _correlation_rule(SigmaCorrelationRule.from_dict(data), path, ruleset)
                waiting.append(rule)
            else:
                rule = _event_rule(SigmaRule.from_dict(data), path, ruleset)
                rules.events.append(rule)
        except Exception as exc:  # any parse/validation error is a rejection reason
            reason = str(exc) if isinstance(exc, _Unsupported) else f"parse error: {type(exc).__name__}: {exc}"
            rules.rejected.append(Rejected(path, reason))
            dead.add((names or [path.stem])[0])
        names = names or [path.stem]
        keys.update(dict.fromkeys(names, names[0]))
    _resolve(waiting, keys, dead, rules)
    return rules


def _resolve(waiting: list[CorrelationRule], keys: dict[str, str], dead: set[str], rules: ServerRules) -> None:
    ready = {r.key for r in rules.events}
    while waiting:
        later = []
        for rule in waiting:
            unknown = [r for r in rule.refs if r not in keys]
            rejected = [r for r in rule.refs if keys.get(r) in dead]
            if unknown:
                reason = f"unknown rule '{unknown[0]}'"
            elif rejected:
                reason = f"references the rejected rule '{rejected[0]}'"
            elif all(keys[r] in ready for r in rule.refs):
                refs = tuple(keys[r] for r in rule.refs)
                rules.correlations.append(CorrelationRule(**{**rule.__dict__, "refs": refs}))
                ready.add(rule.key)
                continue
            else:
                later.append(rule)
                continue
            rules.rejected.append(Rejected(rule.path, reason))
            dead.add(rule.key)
        if len(later) == len(waiting):
            rules.rejected += [Rejected(r.path, "circular reference") for r in later]
            return
        waiting = later
