"""Load Sigma rules, rejecting (never silently skipping) features the matcher does not support.

Written against pySigma 2.5.0: SigmaRule.detection.parsed_condition[i].parsed is a fully
expanded tree of ConditionAND / ConditionOR / ConditionNOT / ConditionFieldEqualsValueExpression.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from sigma import modifiers as M
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaBool, SigmaFieldReference, SigmaNull, SigmaNumber, SigmaString

from cdl.engine.match import condition_trees

SUPPORTED_MODIFIERS = {M.SigmaContainsModifier, M.SigmaStartswithModifier, M.SigmaEndswithModifier, M.SigmaAllModifier,
                       M.SigmaFieldReferenceModifier}
SUPPORTED_VALUES = (SigmaString, SigmaBool, SigmaNumber, SigmaNull, SigmaFieldReference)
_MODIFIER_NAMES = {cls: name for name, cls in M.modifier_mapping.items()}


@dataclass
class LoadedRule:
    id: str
    title: str
    ruleset: str
    path: Path
    rule: SigmaRule
    trees: list  # parsed condition trees, computed once at load time


@dataclass
class Rejected:
    path: Path
    reason: str


def _unsupported(rule: SigmaRule, trees: list) -> str | None:
    ls = rule.logsource
    if (ls.product, ls.service) != ("aws", "cloudtrail"):
        return f"logsource {ls.product}/{ls.service} is not aws/cloudtrail"
    return unsupported_feature(rule, trees)


def unsupported_feature(rule: SigmaRule, trees: list) -> str | None:
    """Why the matcher cannot evaluate this rule, whatever log it is written for."""
    for det in rule.detection.detections.values():
        for item in getattr(det, "detection_items", []):
            for mod in getattr(item, "modifiers", []):
                if mod not in SUPPORTED_MODIFIERS:
                    return f"unsupported modifier '{_MODIFIER_NAMES.get(mod, mod.__name__)}'"
    stack = list(trees)
    while stack:
        node = stack.pop()
        if isinstance(node, (ConditionAND, ConditionOR, ConditionNOT)):
            stack.extend(node.args)
        elif isinstance(node, ConditionFieldEqualsValueExpression):
            if not isinstance(node.value, SUPPORTED_VALUES):
                return f"unsupported value type {type(node.value).__name__}"
        elif isinstance(node, ConditionValueExpression):
            return "keyword detection (no field) is not supported"
        else:
            return f"unsupported condition node {type(node).__name__}"
    return None


def load_rules(dir: Path, ruleset: Literal["custom", "sigmahq"]) -> tuple[list[LoadedRule], list[Rejected]]:
    loaded, rejected = [], []
    for path in sorted(Path(dir).glob("*.yml")):
        try:
            rule = SigmaRule.from_yaml(path.read_text(encoding="utf-8"))
            trees = condition_trees(rule)
            reason = _unsupported(rule, trees)
        except Exception as exc:  # any parse/validation error is a rejection reason
            reason = f"parse error: {type(exc).__name__}: {exc}"
        if reason:
            rejected.append(Rejected(path, reason))
        else:
            loaded.append(LoadedRule(str(rule.id) if rule.id else path.stem, rule.title, ruleset, path, rule, trees))
    return loaded, rejected
