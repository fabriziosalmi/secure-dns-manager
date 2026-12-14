#!/bin/sh
# rDNS Release — tag and upload the tarball produced by build-local.sh.
# Usage: ./release.sh [version]
#   version defaults to the value in Cargo.toml
#   Requires: gh (GitHub CLI) authenticated
#
# Run from the FreeBSD build machine after build-local.sh has produced the tarball.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

die() { echo "ERROR: $1" >&2; exit 1; }

# --- Extract version + target ---
VERSION="${1:-$(grep '^version' "$PROJECT_ROOT/Cargo.toml" | head -1 | sed 's/.*"\(.*\)"/\1/')}"
TAG="v${VERSION}"
ARCH="$(uname -m)"
OS_MAJOR="$(freebsd-version | awk -F. '{print $1}')"
TARGET="freebsd-${OS_MAJOR}-${ARCH}"
STAGE_NAME="rdns-${VERSION}-${TARGET}"
OUTPUTDIR="${RDNS_RELEASE_OUTPUTDIR:-/usr/obj/rdns-release}"

# --- Verify candidate evidence before creating or pushing a Git tag ---
command -v python3 >/dev/null 2>&1 || die "Python 3 is required for the release evidence gate"
cd "$PROJECT_ROOT"
if [ -n "$(git status --porcelain)" ]; then
    die "Working tree is not clean; release evidence must match an immutable candidate"
fi
CANDIDATE_COMMIT=$(git rev-parse HEAD)
EVIDENCE_MANIFEST="${RDNS_RELEASE_EVIDENCE:-${PROJECT_ROOT}/release/evidence/${TAG}.json}"
python3 "$PROJECT_ROOT/scripts/check_release_evidence.py" \
    --manifest "$EVIDENCE_MANIFEST" \
    --spec "$PROJECT_ROOT/SPECS.md" \
    --artifact-root "$PROJECT_ROOT" \
    --candidate-commit "$CANDIDATE_COMMIT" \
    --release-version "$VERSION" \
    || die "Release evidence gate failed; no tag or publication was attempted"

TARBALL="${OUTPUTDIR}/${STAGE_NAME}.tar.xz"
TARBALL_SHA="${TARBALL}.sha256"

echo "============================================"
echo "  rDNS Release"
echo "  Version: ${VERSION}"
echo "  Tag:     ${TAG}"
echo "  Target:  ${TARGET}"
echo "============================================"
echo ""

[ -f "$TARBALL" ]     || die "Tarball not found: $TARBALL (run freebsd/build-local.sh first)"
[ -f "$TARBALL_SHA" ] || die "Checksum not found: $TARBALL_SHA"

EXPECTED_SHA=$(awk '{print $1}' "$TARBALL_SHA")
ACTUAL_SHA=$(sha256 -q "$TARBALL")
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || die "Tarball checksum does not match its sidecar"

tar -xOf "$TARBALL" "${STAGE_NAME}/release-status.json" | cmp - "$EVIDENCE_MANIFEST" \
    || die "Packaged release status does not match the validated evidence manifest"
BUILD_INFO=$(tar -xOf "$TARBALL" "${STAGE_NAME}/BUILD-INFO.txt")
printf '%s\n' "$BUILD_INFO" | grep -Fx "version=${VERSION}" >/dev/null \
    || die "Packaged build metadata version does not match"
printf '%s\n' "$BUILD_INFO" | grep -Fx "target=${TARGET}" >/dev/null \
    || die "Packaged build metadata target does not match"
printf '%s\n' "$BUILD_INFO" | grep -Fx "candidate_commit=${CANDIDATE_COMMIT}" >/dev/null \
    || die "Packaged build was not produced from the release candidate commit"
printf '%s\n' "$BUILD_INFO" | grep -Fx "release_manifest_sha256=$(sha256 -q "$EVIDENCE_MANIFEST")" >/dev/null \
    || die "Packaged build metadata does not match the validated release manifest"

for member in rdns rdns-control rdns.toml.example rdns.rc LICENSE README.md release-status.json BUILD-INFO.txt; do
    tar -tf "$TARBALL" | grep -Fx "${STAGE_NAME}/${member}" >/dev/null \
        || die "Release tarball is missing ${member}"
done

verify_binary_hash() {
    member="$1"
    metadata_key="$2"
    expected=$(printf '%s\n' "$BUILD_INFO" | sed -n "s/^${metadata_key}=//p")
    actual=$(tar -xOf "$TARBALL" "${STAGE_NAME}/${member}" | sha256 -q)
    [ -n "$expected" ] && [ "$actual" = "$expected" ] \
        || die "Packaged ${member} hash does not match build metadata"
}
verify_binary_hash rdns rdns_sha256
verify_binary_hash rdns-control rdns_control_sha256

echo "Artifacts:"
ls -lh "$TARBALL" "$TARBALL_SHA"
echo ""

if [ "${RDNS_RELEASE_VALIDATE_ONLY:-0}" = "1" ]; then
    echo "PASS release preflight: manifest, checksum, packaged status, and build metadata match; no tag or publication attempted"
    exit 0
fi

command -v gh >/dev/null 2>&1 || die "GitHub CLI (gh) not found. Install: pkg install gh"

# --- Ensure git tag exists locally AND on origin ---
#
# Split the checks so an interrupted previous run (local tag created, push
# failed) doesn't leave us stuck forever — the original logic short-circuited
# the whole block when the local tag existed and never caught back up on the
# push, which then tripped `gh release create` ("tag exists locally but has
# not been pushed").
if git rev-parse "$TAG" >/dev/null 2>&1; then
    echo "Tag ${TAG} already exists locally"
else
    echo "Creating tag ${TAG}..."
    git tag -a "$TAG" -m "rDNS ${VERSION}"
fi

if git ls-remote --tags --exit-code origin "refs/tags/${TAG}" >/dev/null 2>&1; then
    echo "Tag ${TAG} already on origin"
else
    echo "Pushing tag ${TAG} to origin..."
    git push origin "$TAG"
fi

# --- Build release body ---
SHA_LINE="$(cat "$TARBALL_SHA")"
SIZE="$(du -h "$TARBALL" | awk '{print $1}')"
BODY="## rDNS v${VERSION}

High-performance, security-focused DNS server — build for ${TARGET}.

### Downloads

| File | Size | Description |
|------|------|-------------|
| \`${STAGE_NAME}.tar.xz\` | ${SIZE} | rdns + rdns-control binaries, example config, rc.d script, LICENSE, README, release-status.json, BUILD-INFO.txt |

### Verify Downloads

\`\`\`
${SHA_LINE}
\`\`\`"

# --- Create or update GitHub release ---
# Pre-release by default, from the very first API call — mirrors AiFw's
# release gate. Anything consuming rDNS releases (or a human grabbing
# "latest") should only ever see builds that were deliberately promoted:
#     gh release edit <tag> --prerelease=false --latest
# Set RDNS_RELEASE_FINAL=1 to cut a stable release directly.
if [ -n "${RDNS_RELEASE_FINAL:-}" ]; then
    CREATE_PRE=""                 # omit --prerelease -> stable, becomes latest
    EDIT_PRE="--prerelease=false"
    echo "Publishing STABLE release (RDNS_RELEASE_FINAL set)."
else
    CREATE_PRE="--prerelease"
    EDIT_PRE="--prerelease=true"
    echo "Publishing PRE-RELEASE (default). Promote after testing with:"
    echo "    gh release edit ${TAG} --prerelease=false --latest"
fi

echo ""
echo "Creating GitHub release ${TAG}..."
if gh release view "$TAG" >/dev/null 2>&1; then
    echo "Release ${TAG} exists, uploading assets..."
    # Flag first, upload after: assets must never sit on a stable release
    # mid-upload. Strict — abort before any asset lands if it can't apply.
    if [ -z "${RDNS_RELEASE_FINAL:-}" ]; then
        gh release edit "$TAG" --prerelease=true
    fi
    gh release upload "$TAG" "$TARBALL" "$TARBALL_SHA" --clobber
    # Publish last; the stable flip (if FINAL) lands only once assets are
    # complete.
    gh release edit "$TAG" --draft=false $EDIT_PRE --title "rDNS v${VERSION}" --notes "$BODY" 2>/dev/null || true
else
    gh release create "$TAG" \
        "$TARBALL" "$TARBALL_SHA" \
        $CREATE_PRE \
        --title "rDNS v${VERSION}" \
        --notes "$BODY"
fi

# --- Cleanup old releases (keep most recent N) ---
MAX_RELEASES=20
echo ""
echo "Checking for old releases to clean up (keeping ${MAX_RELEASES})..."
RELEASE_COUNT=$(gh release list --limit 1000 --json tagName -q 'length')
if [ "$RELEASE_COUNT" -gt "$MAX_RELEASES" ]; then
    DELETE_COUNT=$((RELEASE_COUNT - MAX_RELEASES))
    echo "Found ${RELEASE_COUNT} releases, deleting oldest ${DELETE_COUNT}..."
    gh release list --limit 1000 --json tagName -q '.[].tagName' \
        | tail -n "$DELETE_COUNT" \
        | while read -r OLD_TAG; do
              echo "  Deleting release ${OLD_TAG}..."
              gh release delete "$OLD_TAG" --yes --cleanup-tag 2>/dev/null || true
          done
    echo "Cleanup complete. ${MAX_RELEASES} releases retained."
else
    echo "Only ${RELEASE_COUNT} releases, no cleanup needed."
fi

# --- Cleanup old build artifacts ---
echo "Cleaning old tarballs from ${OUTPUTDIR} (keeping v${VERSION})..."
find "$OUTPUTDIR" -maxdepth 1 -type f -name 'rdns-*' -not -name "*${VERSION}*" -delete 2>/dev/null || true

echo ""
echo "============================================"
echo "  Release complete!"
echo "============================================"
echo ""
gh release view "$TAG" --json url -q '.url'
