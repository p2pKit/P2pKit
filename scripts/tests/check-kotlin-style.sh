#!/usr/bin/env bash
# Zero-dependency Kotlin style check enforcing .editorconfig / AGENTS.md rules
# (120-character maximum line length and no wildcard imports) across library/ main sources.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
else
    echo "FATAL: python3 or python is required" >&2
    exit 1
fi

"$PYTHON_BIN" - "$ROOT" <<'PY'
import re
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
files = subprocess.check_output(
    ["git", "-C", str(root), "ls-files", "library/*/src/*Main/**/*.kt"],
    text=True,
).splitlines()

wildcard_re = re.compile(r"^import\s+.*\.\*\s*$")
violations = []
for rel in sorted(files):
    path = root / rel
    if not path.is_file():
        continue
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if wildcard_re.match(line):
            violations.append(f"{rel}:{idx}: wildcard import is forbidden: {line}")
        if len(line) > 120:
            violations.append(f"{rel}:{idx}: line exceeds 120 characters ({len(line)} chars)")

if violations:
    for item in violations:
        print(item, file=sys.stderr)
    print("FATAL: Kotlin style violations detected in library/ main sources", file=sys.stderr)
    sys.exit(1)

print("RESULT: PASS — library/ main Kotlin sources satisfy 120-char line limit and no wildcard imports")
PY
