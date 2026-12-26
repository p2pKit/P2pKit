#!/usr/bin/env bash
# Produce lock/checksum candidates, verify them strictly, then perform the
# independent remote checksum/signature review. Nothing is committed or pushed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASE_REF="${1:-origin/main}"

cd "$ROOT"
run_phase() {
    local phase="$1" result
    shift
    if "$@"; then result=0; else result=$?; fi
    # Fixed source-owned labels only; command arguments and diagnostics remain
    # in the private capture. Preserve the original status, including failures.
    printf 'DEPENDENCY_GENERATOR_PHASE %s EXIT %s\n' "$phase" "$result" >&2 || :
    return "$result"
}

run_phase WRAPPER scripts/check-gradle-wrapper.sh
# Finish independent prerequisites so a failing ABI comparison does not hide
# the other targets' diagnostics. Gradle still returns nonzero on any failure;
# set -e stops here before integrity/provenance review or candidate publication.
# Only the reviewed hosted candidate adapter opts in; the Terminal helper
# independently admits its fixed workflow/source/ownership/deadline inputs.
# Integrity, strict verification and authenticated provenance stay outside it.
strip_darwinkit_overlay_checksums() {
    python3 -B - "$ROOT/gradle/verification-metadata.xml" "${XTOOL_WORK:-}" "${KOTLIN_VERSION:-2.4.20}" <<'PY_STRIP'
import hashlib
from pathlib import Path
import re
import sys

metadata_path = Path(sys.argv[1])
xtool_work = sys.argv[2]
kotlin_version = sys.argv[3]

if not xtool_work:
    sys.exit("FATAL: DARWINKIT_IOS_ALL_ACTIVE=1 requires XTOOL_WORK to strip overlay checksums")
maven_root = Path(xtool_work) / "maven"
if not maven_root.is_dir():
    sys.exit(f"FATAL: DarwinKit overlay repository missing at {maven_root}")

patched = {}
for name in ("kotlin-native-utils", "kotlin-compiler-embeddable"):
    jar = maven_root / "org/jetbrains/kotlin" / name / kotlin_version / f"{name}-{kotlin_version}.jar"
    if jar.is_file():
        patched[("org.jetbrains.kotlin", name, kotlin_version, jar.name)] = hashlib.sha256(jar.read_bytes()).hexdigest()

if not patched:
    sys.exit(f"FATAL: DarwinKit overlay repository at {maven_root} contains no patched Kotlin JARs for {kotlin_version}")

raw = metadata_path.read_text(encoding="utf-8")
lines = raw.splitlines(keepends=True)
comp_re = re.compile(r'<component\s+group="([^"]+)"\s+name="([^"]+)"\s+version="([^"]+)"')
art_re = re.compile(r'<artifact\s+name="([^"]+)"')
sha_open_re = re.compile(r'^(\s*<sha256\b[^>]*\bvalue="([0-9a-f]{64})"[^>]*?)(/?)>(\r?\n?)$')
also_trust_re = re.compile(r'<also-trust\b[^>]*\bvalue="([0-9a-f]{64})"[^>]*/?>')

out = []
comp = None
i = 0
while i < len(lines):
    line = lines[i]
    m_comp = comp_re.search(line)
    if m_comp:
        comp = m_comp.groups()
        out.append(line)
        i += 1
        continue
    if "</component>" in line:
        comp = None
        out.append(line)
        i += 1
        continue
    m_art = art_re.search(line)
    if m_art and comp is not None:
        key = (*comp, m_art.group(1))
        if key in patched:
            block = [line]
            i += 1
            while i < len(lines):
                block.append(lines[i])
                if "</artifact>" in lines[i]:
                    i += 1
                    break
                i += 1
            patched_digest = patched[key]
            # Parse every <sha256 ...> element (both self-closing and multi-line with <also-trust>).
            sanitized = [block[0]]
            remaining_primary = []
            j = 1
            while j < len(block):
                cur = block[j]
                m_sha = sha_open_re.match(cur)
                if not m_sha:
                    sanitized.append(cur)
                    j += 1
                    continue
                prefix, primary_val, slash, eol = m_sha.groups()
                if slash == "/":
                    if primary_val == patched_digest:
                        # Record only non-patched sibling digests; sole-checksum refusal checked below.
                        j += 1
                        continue
                    remaining_primary.append(primary_val)
                    sanitized.append(cur)
                    j += 1
                    continue
                # Multi-line <sha256 ...> ... </sha256> (Gradle 9.7 <also-trust> format).
                inner = []
                close_line = None
                j += 1
                while j < len(block):
                    if "</sha256>" in block[j]:
                        close_line = block[j]
                        j += 1
                        break
                    inner.append(block[j])
                    j += 1
                if close_line is None:
                    sys.exit(f"FATAL: unterminated <sha256> element for DarwinKit overlay artifact {key}")
                if primary_val == patched_digest:
                    sys.exit(
                        f"FATAL: refusing primary patched DarwinKit overlay checksum for artifact {key}"
                    )
                kept_inner = []
                for child in inner:
                    m_alt = also_trust_re.search(child)
                    if m_alt and m_alt.group(1) == patched_digest:
                        continue
                    kept_inner.append(child)
                remaining_primary.append(primary_val)
                if any(c.strip() for c in kept_inner):
                    sanitized.append(cur)
                    sanitized.extend(kept_inner)
                    sanitized.append(close_line)
                else:
                    # Restore exact self-closing <sha256 .../> line for byte-identical verification XML.
                    sanitized.append(f"{prefix}/>{eol}")
            if not remaining_primary:
                sys.exit(f"FATAL: refusing to strip sole checksum for DarwinKit overlay artifact {key}")
            if any(patched_digest in line_out for line_out in sanitized):
                sys.exit(f"FATAL: patched DarwinKit overlay digest remained in artifact {key}")
            out.extend(sanitized)
            continue
    out.append(line)
    i += 1

updated = "".join(out)
if updated != raw:
    metadata_path.write_text(updated, encoding="utf-8")
PY_STRIP
}

if [[ "${P2PKIT_DEPENDENCY_TERMINAL_GENERATE:-}" == 1 ]]; then
    run_phase GENERATE python3 -B scripts/run-ci-terminal-component.py --component dependency-generate
else
    run_phase GENERATE ./gradlew resolveAndLockAll --write-locks --write-verification-metadata sha256 \
        --continue --no-configure-on-demand --no-daemon --max-workers=2 --no-parallel --console=plain \
        --init-script gradle/dependency-submission-verification.init.gradle
fi
if [[ "${DARWINKIT_IOS_ALL_ACTIVE:-}" == 1 ]]; then
    strip_darwinkit_overlay_checksums
fi
run_phase INTEGRITY scripts/check-dependency-verification.sh
if [[ "${DARWINKIT_IOS_ALL_ACTIVE:-}" == 1 ]]; then
    (
        unset DARWINKIT_IOS_ALL_ACTIVE XTOOL_WORK XTOOL_KONAN_TARGET XTOOL_KONAN_TARGETS
        run_phase STRICT ./gradlew verifyBuildPluginSecurityFloors help --dependency-verification=strict --no-daemon --console=plain
    )
else
    run_phase STRICT ./gradlew verifyBuildPluginSecurityFloors help --dependency-verification=strict --no-daemon --console=plain
fi
# A complete lock-only refresh can reuse identical accepted metadata/policy.
# Scope this default to the curator only, after every required writer/strict
# phase succeeds. Standalone curation still rejects an empty artifact delta;
# an explicit caller refusal (0) or malformed flag is never overwritten here.
P2PKIT_DEPENDENCY_REVIEW_ALLOW_UNCHANGED="${P2PKIT_DEPENDENCY_REVIEW_ALLOW_UNCHANGED-1}" \
    run_phase PROVENANCE scripts/review-dependency-verification.sh "$BASE_REF"
run_phase DIFF git diff --check

echo "RESULT: PASS — dependency lock/checksum candidates are generated and independently reviewed; inspect the complete diff before committing"
