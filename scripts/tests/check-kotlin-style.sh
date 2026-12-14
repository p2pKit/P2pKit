#!/usr/bin/env bash
# Zero-dependency Kotlin style check enforcing .editorconfig / AGENTS.md rules
# (120-character maximum line length and no wildcard imports) across library/ main sources.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
violations=0

while IFS= read -r file; do
    if [[ ! -f "$ROOT/$file" ]]; then
        continue
    fi
    if awk '
        BEGIN { err = 0 }
        /^import[[:space:]]+.*\.\*[[:space:]]*$/ {
            printf "%s:%d: wildcard import is forbidden: %s\n", FILENAME, NR, $0 > "/dev/stderr"
            err = 1
        }
        length($0) > 120 {
            printf "%s:%d: line exceeds 120 characters (%d chars)\n", FILENAME, NR, length($0) > "/dev/stderr"
            err = 1
        }
        END { exit err }
    ' "$ROOT/$file"; then
        :
    else
        violations=1
    fi
done < <(git -C "$ROOT" ls-files 'library/*/src/*Main/**/*.kt' | LC_ALL=C sort)

if [[ "$violations" -ne 0 ]]; then
    echo "FATAL: Kotlin style violations detected in library/ main sources" >&2
    exit 1
fi

echo "RESULT: PASS — library/ main Kotlin sources satisfy 120-char line limit and no wildcard imports"
