#!/usr/bin/env bash
# Validate the committed Gradle dependency-verification allowlist without
# resolving or trusting any new artifact.
set -euo pipefail

ROOT="${P2PKIT_ROOT_OVERRIDE:-$(cd "$(dirname "$0")/.." && pwd)}"
METADATA="$ROOT/gradle/verification-metadata.xml"
PLUGIN_PROVENANCE="$ROOT/gradle/plugin-provenance-policy.txt"

fail() {
    echo "FATAL: $*" >&2
    exit 1
}

[[ -f "$METADATA" ]] || fail "missing Gradle verification metadata"
[[ -f "$PLUGIN_PROVENANCE" ]] || fail "missing Gradle plugin provenance policy"
# Check the mandatory root classpath rule, not unrelated project locking calls
# such as the sanctioned writer's empty Dokka configurations. This admits the
# maintained DSL shape only; it is not a Kotlin compiler or execution proof.
ruby - "$ROOT/build.gradle.kts" <<'RUBY'
require "strscan"

def reject_locking(detail)
    abort "FATAL: root build-plugin classpath dependency locking is not activated " \
        "exactly once in its mandatory configuration rule (#{detail})"
end

path = ARGV.fetch(0)
reject_locking("oversized source") unless File.size(path) <= 1024 * 1024
scanner = StringScanner.new(File.read(path, encoding: "UTF-8"))
tokens = []
until scanner.eos?
    if scanner.scan(/\s+/) || scanner.scan(%r{//[^\n]*})
        next
    elsif scanner.scan(%r{/\*})
        depth = 1
        until depth.zero?
            reject_locking("unterminated comment") if scanner.eos?
            if scanner.scan(%r{/\*})
                depth += 1
            elsif scanner.scan(%r{\*/})
                depth -= 1
            else
                scanner.getch
            end
        end
    elsif scanner.peek(3) == '"""'
        reject_locking("unterminated raw string") unless scanner.scan(/""".*?"""/m)
        tokens << :literal
    elsif scanner.peek(1) == '"'
        reject_locking("unterminated string") unless scanner.scan(/"(?:\\.|[^"\\])*"/m)
        tokens << :literal
    elsif scanner.peek(1) == "'"
        reject_locking("unterminated character") unless scanner.scan(/'(?:\\.|[^'\\])*'/m)
        tokens << :literal
    else
        tokens << (scanner.scan(/[A-Za-z_$][A-Za-z0-9_$]*/) || scanner.getch)
    end
end

uses = tokens.each_index.select { |i| tokens[i] == "buildscript" }
# Reading buildscript.configurations in a later verifier is not another DSL rule.
reject_locking("unsupported buildscript use") unless uses.all? { |i| ["{", "."].include?(tokens[i + 1]) }
starts = uses.select { |i| tokens[i + 1] == "{" }
reject_locking("missing or ambiguous buildscript") unless starts.size == 1
start = starts.first
# The maintained early buildscript may follow imports, never a conditional,
# assignment, deferred callback or another script statement.
prefix = tokens.take(start)
identifier = ->(token) { token.is_a?(String) && token.match?(/\A[A-Za-z_$][A-Za-z0-9_$]*\z/) }
until prefix.empty?
    reject_locking("buildscript is not the root early rule") unless prefix.shift == "import"
    reject_locking("unsupported import") unless identifier.call(prefix.shift)
    while prefix.first == "."
        prefix.shift
        part = prefix.shift
        reject_locking("unsupported import") unless part == "*" || identifier.call(part)
    end
    if prefix.first == "as"
        prefix.shift
        reject_locking("unsupported import alias") unless identifier.call(prefix.shift)
    end
    prefix.shift if prefix.first == ";"
end
reject_locking("unsupported buildscript invocation") unless tokens[start + 1] == "{"
depth = 1
finish = start + 2
while finish < tokens.size && depth.positive?
    depth += 1 if tokens[finish] == "{"
    depth -= 1 if tokens[finish] == "}"
    finish += 1
end
reject_locking("unterminated buildscript") unless depth.zero?
body = tokens[(start + 2)...(finish - 1)]
call = %w[resolutionStrategy . activateDependencyLocking ( )]
mandatory = %w[configurations . configureEach {] + call
reject_locking("missing direct configuration activation") unless body.take(mandatory.size) == mandatory
reject_locking("duplicate or deactivated classpath locking") unless
    body.each_cons(call.size).count { |parts| parts == call } == 1 &&
    !body.include?("deactivateDependencyLocking")
RUBY
[[ -f "$ROOT/buildscript-gradle.lockfile" ]] || fail "missing root build-plugin dependency lock"
grep -Eq '^[^#[:space:]][^=]*:[^=]*=([^,]*,)*classpath(,|$)' \
    "$ROOT/buildscript-gradle.lockfile" ||
    fail "root build-plugin dependency lock contains no classpath components"
grep -Fq 'dependency-verification-1.4.xsd' "$METADATA" ||
    fail "verification metadata does not use the reviewed Gradle 9.7 schema"
[[ "$(grep -Fc '<verify-metadata>true</verify-metadata>' "$METADATA")" == "1" ]] ||
    fail "artifact metadata verification is not enabled exactly once"
[[ "$(grep -Fc '<verify-signatures>false</verify-signatures>' "$METADATA")" == "1" ]] ||
    fail "signature policy changed without an explicit repository-wide migration"

if grep -Eq '<(trusted-artifacts|trusted-keys|ignored-keys|also-trust|sha1|md5)([ >])' "$METADATA"; then
    fail "broad trust, alternate checksum, ignored signing keys, or a weak checksum entered verification metadata"
fi

entries="$(mktemp "${TMPDIR:-/tmp}/p2pkit-verification-entries.XXXXXX")"
trap 'rm -f "$entries"' EXIT

awk -v entries="$entries" '
    function fatal(message) {
        print "FATAL: " message > "/dev/stderr"
        exit 1
    }
    /<component group=/ {
        split($0, fields, "\"")
        if (length(fields) < 7) fatal("malformed component declaration")
        component = fields[2] "|" fields[4] "|" fields[6]
        next
    }
    /<artifact name=/ {
        if (artifact != "") fatal("nested artifact declaration")
        split($0, fields, "\"")
        if (length(fields) < 3 || component == "") fatal("malformed artifact declaration")
        artifact = fields[2]
        checksum_count = 0
        next
    }
    /<sha256 value=/ {
        if (artifact == "") fatal("SHA-256 outside an artifact")
        split($0, fields, "\"")
        checksum = fields[2]
        if (checksum !~ /^[0-9a-f]{64}$/) fatal("invalid SHA-256 for " component "|" artifact)
        checksum_count++
        print component "|" artifact "|" checksum >> entries
        next
    }
    /<\/artifact>/ {
        if (artifact == "") fatal("artifact close without an open artifact")
        if (checksum_count != 1) fatal("artifact must have exactly one SHA-256: " component "|" artifact)
        artifact = ""
        checksum_count = 0
        next
    }
    END {
        if (artifact != "") fatal("unterminated artifact declaration")
    }
' "$METADATA" || fail "verification metadata structure is invalid"

[[ -s "$entries" ]] || fail "verification metadata contains no artifact checksums"
duplicate="$(LC_ALL=C sort "$entries" | uniq -d | head -1)"
[[ -z "$duplicate" ]] || fail "duplicate verified artifact entry: $duplicate"

policy_components="$(mktemp "${TMPDIR:-/tmp}/p2pkit-plugin-policy.XXXXXX")"
trap 'rm -f "$entries" "$policy_components"' EXIT
: >"$policy_components"
while IFS='|' read -r group module version repository workflow source_ref source_digest extra; do
    [[ -z "$group" || "$group" == \#* ]] && continue
    [[ -z "${extra:-}" ]] || fail "malformed Gradle plugin provenance policy"
    [[ "$group" =~ ^[A-Za-z0-9_.-]+$ &&
        "$module" =~ ^[A-Za-z0-9_.-]+$ &&
        "$version" =~ ^[A-Za-z0-9_.-]+$ ]] ||
        fail "invalid component in Gradle plugin provenance policy"
    [[ "$repository" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] ||
        fail "invalid repository in Gradle plugin provenance policy"
    [[ "$workflow" =~ ^${repository}/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$ ]] ||
        fail "invalid signer workflow in Gradle plugin provenance policy"
    [[ "$source_ref" =~ ^refs/tags/[A-Za-z0-9._/-]+$ ]] ||
        fail "plugin provenance policy must pin a release tag"
    [[ "$source_digest" =~ ^[0-9a-f]{40}$|^[0-9a-f]{64}$ ]] ||
        fail "plugin provenance policy must pin a source digest"
    coordinate="$group:$module:$version"
    jar="$module-$version.jar"
    grep -Eq "^${group//./\\.}\\|${module//./\\.}\\|${version//./\\.}\\|${jar//./\\.}\\|[0-9a-f]{64}$" \
        "$entries" || fail "plugin provenance policy JAR is absent from verification metadata: $coordinate"
    grep -Eq "^${group//./\\.}:${module//./\\.}:${version//./\\.}=([^,]*,)*classpath(,|$)" \
        "$ROOT/buildscript-gradle.lockfile" ||
        fail "plugin provenance policy component is absent from the buildscript lock: $coordinate"
    printf '%s\n' "$coordinate" >>"$policy_components"
done <"$PLUGIN_PROVENANCE"
duplicate_policy="$(LC_ALL=C sort "$policy_components" | uniq -d | head -1)"
[[ -z "$duplicate_policy" ]] || fail "duplicate Gradle plugin provenance policy: $duplicate_policy"

stale_utp="$(find "$ROOT" -name '*gradle.lockfile' -type f -exec \
    grep -H -m1 -E '(^|[=,])_internal-unified-test-platform-' {} + 2>/dev/null | head -1 || true)"
[[ -z "$stale_utp" ]] ||
    fail "dependency lock retains a removed AGP internal UTP configuration: $stale_utp"

echo "RESULT: PASS — strict SHA-256 metadata and current dependency locks are fail closed"
