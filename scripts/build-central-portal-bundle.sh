#!/usr/bin/env bash
# Build a signed, checksummed Central Publisher Portal upload bundle.
# This command never performs a network upload.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^VERSION_NAME=//p' "$ROOT/gradle.properties" | tr -d '[:space:]')"
GROUP="$(sed -n 's/^GROUP=//p' "$ROOT/gradle.properties" | tr -d '[:space:]')"

usage() {
    cat <<EOF
Usage: scripts/build-central-portal-bundle.sh [absolute-or-relative-output.zip]

Requires exactly one of ORG_GRADLE_PROJECT_signingInMemoryKey or
ORG_GRADLE_PROJECT_signingInMemoryKeyBase64, plus
ORG_GRADLE_PROJECT_signingInMemoryKeyPassword and the public
MAVEN_SIGNING_KEY_FINGERPRINT. The output is created locally and never uploaded.
EOF
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    usage
    exit 0
fi

fail() {
    echo "FATAL: $*" >&2
    exit 1
}

decode_base64_file() {
    local encoded="$1" destination="$2"
    if printf '%s' "$encoded" | base64 --decode >"$destination" 2>/dev/null; then
        return
    fi
    if printf '%s' "$encoded" | base64 -D >"$destination" 2>/dev/null; then
        return
    fi
    fail "MAVEN signing key is not valid base64"
}

file_size() {
    local file="$1"
    if stat -f '%z' "$file" >/dev/null 2>&1; then
        stat -f '%z' "$file"
    else
        stat -c '%s' "$file"
    fi
}

valid_signature_fingerprint() {
    local status="$1"
    # Consume the full stream (including trailing notation/status records).
    # VALIDSIG binds a signing subkey to its primary fingerprint in field 12.
    awk '$1 == "[GNUPG:]" && $2 ~ /^(BADSIG|ERRSIG|NO_PUBKEY|EXPSIG|EXPKEYSIG|REVKEYSIG|KEYEXPIRED|SIGEXPIRED|FAILURE|ERROR|NODATA)$/ { bad = 1 }
         $1 == "[GNUPG:]" && $2 == "VALIDSIG" {
             count++
             signer = toupper($3)
             fingerprint = NF == 12 ? toupper($12) : signer
             if ((NF != 11 && NF != 12) || $11 != "00" ||
                 (length(signer) != 40 && length(signer) != 64) || signer !~ /^[A-F0-9]+$/ ||
                 (length(fingerprint) != 40 && length(fingerprint) != 64) || fingerprint !~ /^[A-F0-9]+$/) bad = 1
         }
         END { if (count == 1 && !bad) print fingerprint }' <<<"$status"
}

[[ -n "$VERSION" && -n "$GROUP" ]] || fail "GROUP/VERSION_NAME is missing from gradle.properties"
[[ "$VERSION" != *-SNAPSHOT ]] || fail "Central release bundle cannot use a SNAPSHOT version"

plain_key="${ORG_GRADLE_PROJECT_signingInMemoryKey:-}"
base64_key="${ORG_GRADLE_PROJECT_signingInMemoryKeyBase64:-}"
if [[ -n "$plain_key" && -n "$base64_key" ]]; then
    fail "configure only one in-memory signing-key representation"
fi
[[ -n "$plain_key" || -n "$base64_key" ]] || fail "an in-memory signing key is required"
[[ -n "${ORG_GRADLE_PROJECT_signingInMemoryKeyPassword:-}" ]] ||
    fail "ORG_GRADLE_PROJECT_signingInMemoryKeyPassword is required"
expected_fingerprint="$(printf '%s' "${MAVEN_SIGNING_KEY_FINGERPRINT:-}" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')"
[[ "$expected_fingerprint" =~ ^[A-F0-9]{40}$|^[A-F0-9]{64}$ ]] ||
    fail "MAVEN_SIGNING_KEY_FINGERPRINT must be a complete 40- or 64-hex fingerprint"

for command in base64 git gpg gpgconf jq openssl python3 unzip zip; do
    command -v "$command" >/dev/null 2>&1 || fail "$command is required"
done

SOURCE_SHA="$(git -C "$ROOT" rev-parse --verify 'HEAD^{commit}')"
SOURCE_TREE="$(git -C "$ROOT" rev-parse --verify 'HEAD^{tree}')"
[[ -z "$(git -C "$ROOT" status --porcelain --untracked-files=all)" ]] ||
    fail "signed original evidence requires clean committed source"

OUTPUT="${1:-$ROOT/build/central/p2pkit-$VERSION-central-bundle.zip}"
if [[ "$OUTPUT" != /* ]]; then
    OUTPUT="$(pwd)/$OUTPUT"
fi
[[ "$OUTPUT" == *.zip ]] || fail "output must have a .zip extension: $OUTPUT"
MANIFEST="${OUTPUT%.zip}.manifest.sha256"
SUMMARY="${OUTPUT%.zip}.summary.json"
PUBLIC_KEY="${OUTPUT%.zip}.public.asc"
for output_file in "$OUTPUT" "$MANIFEST" "$SUMMARY" "$PUBLIC_KEY"; do
    [[ ! -e "$output_file" && ! -L "$output_file" ]] || fail "refusing to overwrite existing output: $output_file"
done

REPOSITORY="$(mktemp -d "${P2PKIT_RELEASE_TMPDIR:-/tmp}/p2pkit-central-bundle.XXXXXX")"
GNUPGHOME=""
gnupg_ready=false
cleanup_bundle() {
    local status=$? cleanup_failed=false
    trap - EXIT
    trap '' HUP INT TERM
    if [[ "$gnupg_ready" == true ]] &&
        ! gpgconf --homedir "$GNUPGHOME" --kill all >/dev/null 2>&1; then
        # Keep this exact socket/keyring directory reachable for retirement.
        echo "FATAL: could not stop isolated bundle GPG workers; private directory retained" >&2
        cleanup_failed=true
    elif ! rm -rf -- "$REPOSITORY"; then
        cleanup_failed=true
    fi
    if [[ "$status" -eq 0 && "$cleanup_failed" == true ]]; then
        status=1
    fi
    exit "$status"
}
trap cleanup_bundle EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
KEY_FILE="$REPOSITORY/release-key.asc"
GNUPGHOME="$REPOSITORY/gnupg"
mkdir -m 700 "$GNUPGHOME"
gnupg_ready=true
if [[ -n "$base64_key" ]]; then
    decode_base64_file "$base64_key" "$KEY_FILE"
else
    printf '%s' "$plain_key" >"$KEY_FILE"
fi
chmod 600 "$KEY_FILE"

actual_fingerprint="$(
    gpg --batch --homedir "$GNUPGHOME" --show-keys --with-colons "$KEY_FILE" 2>/dev/null |
        awk -F: '$1 == "fpr" && fingerprint == "" { fingerprint = toupper($10) }
                 END { if (fingerprint != "") print fingerprint }'
)"
[[ -n "$actual_fingerprint" ]] || fail "could not read a fingerprint from the signing key"
[[ "$actual_fingerprint" == "$expected_fingerprint" ]] ||
    fail "signing key fingerprint does not match MAVEN_SIGNING_KEY_FINGERPRINT"

echo "==> Publishing signed $GROUP:*:$VERSION into an isolated repository"
signing_isolation_args=()
if [[ -n "$base64_key" ]]; then
    # Override any legacy user-level plaintext Gradle property without reading it.
    signing_isolation_args+=("-PsigningInMemoryKey=")
else
    signing_isolation_args+=("-PsigningInMemoryKeyBase64=")
fi
(
    cd "$ROOT"
    # Release signatures are key-specific outputs, but Gradle's Sign task does
    # not safely encode private key material into cache/up-to-date identities.
    # Rebuild in an ephemeral daemon with caches disabled so a prior local key
    # rotation or reused local build state cannot contribute stale .asc files
    # to the immutable Central bundle. Release builds must not run concurrently
    # in the same worktree.
    darwinkit_verify_args=()
    if [[ "${DARWINKIT_IOS_ALL_ACTIVE:-0}" == "1" ]]; then
        darwinkit_verify_args+=("--dependency-verification=lenient")
    fi
    ./gradlew --no-daemon --no-build-cache --rerun-tasks --console=plain \
        "${darwinkit_verify_args[@]}" \
        publishToMavenLocal \
        "${signing_isolation_args[@]}" \
        -PreleasePublication=true \
        -Dmaven.repo.local="$REPOSITORY"
)

"$ROOT/scripts/check-publish-artifacts.sh" "$REPOSITORY"

GROUP_PATH="${GROUP//.//}"
BASE="$REPOSITORY/$GROUP_PATH"
[[ -d "$BASE" ]] || fail "expected published group directory is missing: $BASE"

# Maven-local metadata is mutable repository state, not an immutable deployment.
find "$BASE" -type f -name 'maven-metadata*' -delete

gpg --batch --homedir "$GNUPGHOME" --import "$KEY_FILE" >/dev/null 2>&1 ||
    fail "could not import the release key into the isolated verification keyring"
# Only the public certificate leaves this private, temporary verification home.
# Never retain the imported key, its private backup, or its passphrase as evidence.
gpg --batch --homedir "$GNUPGHOME" --armor --export "$expected_fingerprint" \
    >"$REPOSITORY/public-key.asc" 2>/dev/null || fail "could not export the public signing certificate"
[[ -s "$REPOSITORY/public-key.asc" ]] || fail "public signing certificate export is empty"

unsigned=0
invalid_signature=0
checked=0
while IFS= read -r -d '' artifact; do
    signature="$artifact.asc"
    checked=$((checked + 1))
    if [[ ! -s "$signature" ]]; then
        echo "FAIL missing signature: ${artifact#"$REPOSITORY/"}" >&2
        unsigned=$((unsigned + 1))
        continue
    fi
    signature_status=0
    status="$(gpg --batch --homedir "$GNUPGHOME" --status-fd 1 \
        --verify "$signature" "$artifact" 2>/dev/null)" || signature_status=$?
    signature_fingerprint="$(valid_signature_fingerprint "$status")"
    if [[ "$signature_status" -ne 0 || "$signature_fingerprint" != "$expected_fingerprint" ]]; then
        echo "FAIL invalid or unexpected signature: ${artifact#"$REPOSITORY/"}" >&2
        invalid_signature=$((invalid_signature + 1))
    fi
done < <(
    find "$BASE" -type f \
        ! -name '*.asc' \
        ! -name '*.md5' \
        ! -name '*.sha1' \
        ! -name '*.sha256' \
        ! -name '*.sha512' \
        -print0
)

[[ $checked -eq 121 ]] || {
    printf 'CENTRAL_SIGNATURE_COUNTS CHECKED %s UNSIGNED %s INVALID %s\n' "$checked" "$unsigned" "$invalid_signature"
    # Failure-only, fixed numeric diagnosis. Never rewrite the expected roster
    # or admit a partial/extra publication in order to make this gate pass.
    python3 -B - "$ROOT/scripts" "$REPOSITORY" "$VERSION" <<'PY_INVENTORY' || true
import sys
sys.path.insert(0, sys.argv[1])
from central_bundle_evidence import print_inventory_diagnostics
try:
    print_inventory_diagnostics(sys.argv[2], sys.argv[3])
except (OSError, ValueError):
    print("CENTRAL_INVENTORY_UNAVAILABLE")
PY_INVENTORY
    fail "complete Central publication requires exactly 121 signed files across 21 coordinates"
}
[[ $unsigned -eq 0 ]] || fail "$unsigned of $checked publication files lack PGP signatures"
[[ $invalid_signature -eq 0 ]] ||
    fail "$invalid_signature of $checked publication files have invalid or unexpected signatures"

# The count alone cannot reject an equal-size substitution. Require every exact
# source-version member, including the four KMP tooling JSON originals.
python3 -B - "$ROOT/scripts" "$REPOSITORY" "$VERSION" <<'PY_ROSTER' || fail "Central publication differs from the exact signed roster"
import sys
sys.path.insert(0, sys.argv[1])
from central_bundle_evidence import require_repository_inventory
require_repository_inventory(sys.argv[2], sys.argv[3])
PY_ROSTER

echo "==> Generating Central-required checksums"
while IFS= read -r -d '' artifact; do
    for algorithm in md5 sha1 sha256 sha512; do
        digest="$(openssl dgst "-$algorithm" "$artifact" | awk '{print $NF}')"
        [[ -n "$digest" ]] || fail "failed to calculate $algorithm for $artifact"
        printf '%s\n' "$digest" >"$artifact.$algorithm"
    done
done < <(
    find "$BASE" -type f \
        ! -name '*.asc' \
        ! -name '*.md5' \
        ! -name '*.sha1' \
        ! -name '*.sha256' \
        ! -name '*.sha512' \
        -print0
)

mkdir -p "$(dirname "$OUTPUT")"
: >"$MANIFEST"
while IFS= read -r artifact; do
    relative="${artifact#"$REPOSITORY/"}"
    digest="$(openssl dgst -sha256 "$artifact" | awk '{print $NF}')"
    printf '%s  %s\n' "$digest" "$relative" >>"$MANIFEST"
done < <(find "$BASE" -type f | LC_ALL=C sort)

(
    cd "$REPOSITORY"
    zip -X -q -r "$OUTPUT" "$GROUP_PATH"
)
unzip -tq "$OUTPUT" >/dev/null

BUNDLE_SIZE="$(file_size "$OUTPUT")"
[[ "$BUNDLE_SIZE" -lt 1073741824 ]] || fail "Central bundle exceeds the 1 GiB upload limit"
BUNDLE_SHA256="$(openssl dgst -sha256 "$OUTPUT" | awk '{print $NF}')"
MANIFEST_SHA256="$(openssl dgst -sha256 "$MANIFEST" | awk '{print $NF}')"
cp "$REPOSITORY/public-key.asc" "$PUBLIC_KEY"
PUBLIC_KEY_SHA256="$(openssl dgst -sha256 "$PUBLIC_KEY" | awk '{print $NF}')"
[[ "$(git -C "$ROOT" rev-parse --verify 'HEAD^{commit}')" == "$SOURCE_SHA" &&
   "$(git -C "$ROOT" rev-parse --verify 'HEAD^{tree}')" == "$SOURCE_TREE" &&
   -z "$(git -C "$ROOT" status --porcelain --untracked-files=all)" ]] ||
    fail "source changed while producing signed original evidence"
jq -n \
    --arg group "$GROUP" \
    --arg version "$VERSION" \
    --arg signingKeyFingerprint "$expected_fingerprint" \
    --arg bundleFile "$(basename "$OUTPUT")" \
    --arg bundleSha256 "$BUNDLE_SHA256" \
    --arg sourceSha "$SOURCE_SHA" \
    --arg sourceTree "$SOURCE_TREE" \
    --arg manifestSha256 "$MANIFEST_SHA256" \
    --arg publicKeyFile "$(basename "$PUBLIC_KEY")" \
    --arg publicKeySha256 "$PUBLIC_KEY_SHA256" \
    --argjson bundleSizeBytes "$BUNDLE_SIZE" \
    --argjson signedFiles "$checked" \
    '{
        schemaVersion: 2,
        group: $group,
        version: $version,
        signingKeyFingerprint: $signingKeyFingerprint,
        bundleFile: $bundleFile,
        bundleSha256: $bundleSha256,
        bundleSizeBytes: $bundleSizeBytes,
        signedFiles: $signedFiles,
        sourceSha: $sourceSha,
        sourceTree: $sourceTree,
        manifestSha256: $manifestSha256,
        publicKeyFile: $publicKeyFile,
        publicKeySha256: $publicKeySha256
    }' >"$SUMMARY"

echo "RESULT: PASS — signed Central Portal bundle created (not uploaded)"
echo "Bundle: $OUTPUT"
echo "Manifest: $MANIFEST"
echo "Summary: $SUMMARY"
echo "Public signing certificate: $PUBLIC_KEY"
echo "SHA-256: $BUNDLE_SHA256"
