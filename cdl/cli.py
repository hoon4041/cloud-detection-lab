"""Single entry point: python -m cdl <command>."""

from __future__ import annotations

import argparse
import importlib

# Modules that expose register(subparsers); each sets a `func(args) -> int` default.
COMMAND_MODULES: list[str] = [
    "cdl.attacks.run",
    "cdl.lab.leftovers",
    "cdl.benign.scenarios",
    "cdl.collector.lookup",
    "cdl.engine.detect",
    "cdl.eval.metrics",
    "cdl.eval.report",
    "cdl.public.data",
    "cdl.public.evaluate",
    "cdl.server.detect",
    "cdl.server.review",
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cdl")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in COMMAND_MODULES:
        importlib.import_module(name).register(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)
