"""Find AWS secrets and account IDs before they are committed."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

PATTERNS = [
    ("access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("account id", re.compile(r"\b\d{12}\b")),
    # Only a real-looking 40-char secret value, not dummy test kwargs like ="y".
    ("secret access key", re.compile(r"aws_secret_access_key\s*[=:]\s*[\"']?[A-Za-z0-9/+]{40}", re.IGNORECASE)),
]
# Documentation placeholders and the public fictitious account Stratus Red Team uses.
ALLOWED = {"123456789012", "AKIAIOSFODNN7EXAMPLE", "193672423079"}
REPEATED_DIGITS = re.compile(r"(\d)\1{11}")


UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")


def scan_text(text: str) -> list[str]:
    text = UUID.sub("<uuid>", text)  # a UUID's last group can be 12 digits
    found = []
    for label, pattern in PATTERNS:
        for m in pattern.finditer(text):
            value = m.group(0)
            if value in ALLOWED or REPEATED_DIGITS.fullmatch(value):
                continue
            found.append(f"{label}: {value[:6]}...")
    return found


def _files(staged: bool) -> list[Path]:
    args = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"] if staged else ["git", "ls-files"]
    out = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    return [Path(p) for p in out.splitlines() if p]


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    bad = 0
    for path in _files(staged="--staged" in argv):
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError):
            continue
        for item in scan_text(text):
            print(f"{path}: {item}")
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
