#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORKFLOW="$ROOT/.github/workflows/osv-scanner.yml"
CONFIG="$ROOT/osv-scanner.toml"
UPSTREAM_SBOM="library/p2p-transport-lan/vendor/jmdns/upstream.cdx.json"

fail() {
    echo "FATAL: $*" >&2
    exit 1
}

declare -a expected=()
while IFS= read -r lockfile; do
    if ! grep -Eq '^[^#[:space:]][^=]*:[^=]*=' "$ROOT/$lockfile"; then
        continue
    fi
    if [[ "$(basename "$lockfile")" != "gradle.lockfile" ]]; then
        expected+=("--lockfile=gradle.lockfile:./$lockfile")
    else
        expected+=("--lockfile=./$lockfile")
    fi
done < <(git -C "$ROOT" ls-files '*gradle.lockfile' | LC_ALL=C sort)

buildscript_lock="buildscript-gradle.lockfile"
git -C "$ROOT" ls-files --error-unmatch "$buildscript_lock" >/dev/null 2>&1 ||
    fail "root build-plugin lock is not tracked: $buildscript_lock"
grep -Eq '^[^#[:space:]][^=]*:[^=]*=([^,]*,)*classpath(,|$)' "$ROOT/$buildscript_lock" ||
    fail "root build-plugin lock contains no classpath dependencies"

git -C "$ROOT" ls-files --error-unmatch "$UPSTREAM_SBOM" >/dev/null 2>&1 ||
    fail "embedded JmDNS upstream advisory inventory is not tracked: $UPSTREAM_SBOM"
[[ "$(grep -Fxc "        --sbom=./$UPSTREAM_SBOM" "$WORKFLOW" || true)" == "1" ]] ||
    fail "OSV workflow must scan the exact upstream advisory inventory once"
[[ "$(grep -Ec '^[[:space:]]+--sbom=' "$WORKFLOW" || true)" == "1" ]] ||
    fail "OSV workflow must not admit other upstream SBOM inputs"
if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
else
    fail "python3 or python is required to validate the upstream SBOM inventory"
fi
"$PYTHON_BIN" "$ROOT/scripts/validate-sbom.py" --upstream-inventory

git -C "$ROOT" ls-files --error-unmatch "osv-scanner.toml" >/dev/null 2>&1 ||
    fail "OSV exception policy is not tracked"
[[ "$(grep -Fxc '        --config=./osv-scanner.toml' "$WORKFLOW" || true)" == "1" ]] ||
    fail "OSV workflow must apply the repository-wide exception policy exactly once"
# The candidate must be scanned without the retired Kotlin exception or a
# replacement alias/package filter. Permit only comments and blank lines;
# accepting any future scanner configuration requires an explicit policy review.
awk '/^[[:space:]]*(#|$)/ { next } { exit 1 }' "$CONFIG" ||
    fail "OSV repository config must contain only comments and blank lines; filters are not permitted"

# Gradle verification metadata is a checksum allowlist that retains historical
# artifacts. It is not resolved dependency state, so treating it as a lockfile
# reports removed versions as current vulnerabilities.
if grep -Fq -- '--lockfile=./gradle/verification-metadata.xml' "$WORKFLOW"; then
    fail "OSV workflow must not scan Gradle verification metadata as dependency state"
fi

for argument in "${expected[@]}"; do
    count="$(grep -Fxc "        $argument" "$WORKFLOW" || true)"
    [[ "$count" == "1" ]] ||
        fail "OSV workflow must contain exactly one '$argument' entry (found $count)"
done

actual_count="$(grep -Ec '^[[:space:]]+--lockfile=' "$WORKFLOW")"
[[ "$actual_count" == "${#expected[@]}" ]] ||
    fail "OSV workflow has $actual_count lockfile arguments; expected ${#expected[@]} non-empty dependency inputs"

echo "RESULT: PASS — OSV scans all ${#expected[@]} non-empty Gradle dependency locks and the verified upstream inventory"
