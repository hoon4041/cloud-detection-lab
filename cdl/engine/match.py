"""Evaluate a parsed Sigma rule against one CloudTrail record (a JSON dict)."""

from __future__ import annotations

from fnmatch import fnmatchcase

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaBool, SigmaFieldReference, SigmaNull, SigmaNumber, SigmaString, SpecialChars



def _resolve(event, path: str) -> list:
    """Values at a dotted path; lists along the way fan out. Empty list = field absent."""
    current = [event]
    for part in path.split("."):
        nxt = []
        for node in current:
            if isinstance(node, dict) and part in node:
                value = node[part]
                nxt.extend(value if isinstance(value, list) else [value])
        current = nxt
    return current


def _glob(s: SigmaString) -> str:
    out = []
    for part in s.s:
        if part is SpecialChars.WILDCARD_MULTI:
            out.append("*")
        elif part is SpecialChars.WILDCARD_SINGLE:
            out.append("?")
        else:
            out.append("".join(f"[{c}]" if c in "*?[]" else c for c in str(part)))
    return "".join(out).lower()


def _as_text(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _value_matches(expected, actual) -> bool:
    if isinstance(expected, SigmaNull):
        return actual is None
    if actual is None:
        return False
    if isinstance(expected, SigmaBool):
        if isinstance(actual, bool):
            return actual == expected.boolean
        return _as_text(actual).lower() == _as_text(expected.boolean)
    if isinstance(expected, SigmaNumber):
        try:
            return float(actual) == float(expected.number)
        except (TypeError, ValueError):
            return False
    if isinstance(expected, SigmaString):
        if isinstance(actual, (dict, list)):
            return False
        return fnmatchcase(_as_text(actual).lower(), _glob(expected))
    raise TypeError(f"unsupported Sigma value type {type(expected).__name__}")


def _reference_matches(ref: SigmaFieldReference, actual, event: dict) -> bool:
    """Compare two fields of the same event literally (no wildcards); an absent field never matches."""
    if actual is None or isinstance(actual, (dict, list)):
        return False
    left = _as_text(actual).lower()
    for other in _resolve(event, ref.field):
        if other is None or isinstance(other, (dict, list)):
            continue
        right = _as_text(other).lower()
        # pySigma sets both flags for |contains
        if ref.starts_with and ref.ends_with:
            hit = right in left
        elif ref.starts_with:
            hit = left.startswith(right)
        elif ref.ends_with:
            hit = left.endswith(right)
        else:
            hit = left == right
        if hit:
            return True
    return False


def _field_matches(node: ConditionFieldEqualsValueExpression, event: dict) -> bool:
    values = _resolve(event, node.field)
    if isinstance(node.value, SigmaFieldReference):
        return any(_reference_matches(node.value, v, event) for v in values)
    if not values:
        return isinstance(node.value, SigmaNull)
    return any(_value_matches(node.value, v) for v in values)


def evaluate(node, event: dict) -> bool:
    if isinstance(node, ConditionAND):
        return all(evaluate(a, event) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(evaluate(a, event) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _field_matches(node, event)
    raise TypeError(f"unsupported condition node {type(node).__name__}")


def condition_trees(rule: SigmaRule) -> list:
    """Parse once and keep the result: pySigma re-parses on every access to `.parsed`."""
    return [cond.parsed for cond in rule.detection.parsed_condition]


def trees_match(trees: list, event: dict) -> bool:
    return any(evaluate(tree, event) for tree in trees)


def rule_matches(rule: SigmaRule, event: dict) -> bool:
    return trees_match(condition_trees(rule), event)
