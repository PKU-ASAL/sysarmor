#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
build="$REPO/.github/workflows/release-build.yml"
candidate="$REPO/.github/workflows/release-candidate.yml"
stable="$REPO/.github/workflows/release-stable.yml"
renderer="$REPO/release/packages/render-github-release-notes.sh"
dependabot="$REPO/.github/dependabot.yml"
root_makefile="$REPO/Makefile"

require_file() {
  if [[ ! -f "$1" ]]; then
    echo "[release-workflow-contract][ERROR] missing file: $1" >&2
    exit 1
  fi
}

require_file "$build"
require_file "$candidate"
require_file "$stable"
require_file "$root_makefile"
require_file "$renderer"
test ! -e "$REPO/.github/workflows/dev-prerelease.yml"

grep -Fq 'workflow_call:' "$build"
grep -Fq 'release_type:' "$build"
grep -Fq 'content_key_id:' "$build"
grep -Fq 'release_environment:' "$build"
grep -Fq 'SYSARMOR_ARTIFACT_SIGNING_KEY_PEM' "$build"
grep -Fq 'SYSARMOR_CONTENT_SIGNING_KEY_PEM' "$build"
grep -Fq 'SYSARMOR_CONTENT_KEY_ID' "$build"
grep -Fq 'contents: read' "$build"
grep -Fq 'id-token: write' "$build"
grep -Fq 'attestations: write' "$build"
grep -Fq 'go test ./...' "$build"
grep -Fq 'sudo make test-distribution SOURCE=local' "$build"
grep -Fq 'container-entrypoint.sh' "$build"
grep -Fq 'CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o dist/bin/sysarmor-agent ./apps/endpoint/cmd/sysarmor-agent' "$build"
grep -Fq 'CGO_ENABLED=0 go build -ldflags "-X main.version=$VERSION" -o dist/bin/sysarmorctl ./apps/cli/cmd/sysarmorctl' "$build"
grep -Fq 'agent_version="$(dist/bin/sysarmor-agent version)"' "$build"
grep -Fq 'ctl_version="$(dist/bin/sysarmorctl version)"' "$build"
grep -Fq '[[ "$agent_version" == "$VERSION" ]]' "$build"
grep -Fq '[[ "$ctl_version" == "$VERSION" ]]' "$build"
if grep -R -n -w --include='*.sh' rg "$REPO/test/suites/distribution/package" |
  grep -v 'release-workflow-contract.sh'; then
  echo "[release-workflow-contract][ERROR] distribution contracts require non-default rg" >&2
  exit 1
fi
grep -Fq -- '--tetragon-mode download' "$build"
grep -Fq -- '--signing-key "$manifest_key"' "$build"
grep -Fq -- '--content-signing-key "$content_key"' "$build"
grep -Fq -- '--content-key-id "$CONTENT_KEY_ID"' "$build"
grep -Fq 'openssl genrsa' "$build"
grep -Fq 'openssl genpkey -algorithm ED25519' "$build"
grep -Fq 'sha256sum -c SHA256SUMS' "$build"
grep -Fq 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1' "$build"
grep -Fq 'actions/setup-go@b7ad1dad31e06c5925ef5d2fc7ad053ef454303e # v7.0.0' "$build"
grep -Fq 'actions/attest-build-provenance@0f67c3f4856b2e3261c31976d6725780e5e4c373 # v4.1.1' "$build"
grep -Fq 'actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1' "$build"

grep -Fq 'workflow_dispatch:' "$candidate"
grep -Fq 'rc_number:' "$candidate"
grep -Fq 'release/v' "$candidate"
grep -Fq '^[1-9][0-9]*$' "$candidate"
grep -Fq 'uses: ./.github/workflows/release-build.yml' "$candidate"
grep -Fq 'release_type: rc' "$candidate"
grep -Fq 'contents: write' "$candidate"
grep -Fq -- '--target "$SOURCE_SHA"' "$candidate"
grep -Fq 'ref: ${{ needs.build.outputs.source_sha }}' "$candidate"
grep -Fq 'render-github-release-notes.sh "$VERSION" "$GITHUB_REPOSITORY" rc' "$candidate"
grep -Fq -- '--notes-file "$RUNNER_TEMP/release-notes.md"' "$candidate"
if grep -Fq -- '--generate-notes' "$candidate"; then
  echo "[release-workflow-contract][ERROR] candidate release must use rendered notes" >&2
  exit 1
fi
grep -Fq -- '--prerelease' "$candidate"
grep -Fq 'actions/download-artifact@3e5f45b2cfb9172054b4087a40e8e0b5a5461e7c # v8.0.1' "$candidate"

grep -Fq 'workflow_dispatch:' "$stable"
grep -Fq 'accepted_rc_tag:' "$stable"
grep -Fq '"$GITHUB_REF" != '\''refs/heads/main'\''' "$stable"
grep -Fq 'production-release' "$stable"
grep -Fq '[[ "$RC_TAG" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)-rc\.[1-9][0-9]*$ ]]' "$stable"
grep -Fq '[[ "${BASH_REMATCH[1]}" == "$VERSION_INPUT" ]]' "$stable"
grep -Fq 'git rev-parse "HEAD^{tree}"' "$stable"
grep -Fq 'git rev-parse "$RC_TAG^{tree}"' "$stable"
grep -Fq 'uses: ./.github/workflows/release-build.yml' "$stable"
grep -Fq 'release_type: ga' "$stable"
grep -Fq 'contents: write' "$stable"
grep -Fq -- '--target "$SOURCE_SHA"' "$stable"
grep -Fq 'ref: ${{ needs.build.outputs.source_sha }}' "$stable"
grep -Fq 'render-github-release-notes.sh "$VERSION" "$GITHUB_REPOSITORY" ga' "$stable"
grep -Fq -- '--notes-file "$RUNNER_TEMP/release-notes.md"' "$stable"
if grep -Fq -- '--generate-notes' "$stable"; then
  echo "[release-workflow-contract][ERROR] stable release must use rendered notes" >&2
  exit 1
fi
if grep -Fq -- '--prerelease' "$stable"; then
  echo "[release-workflow-contract][ERROR] stable release must not be a prerelease" >&2
  exit 1
fi

test -f "$dependabot"
grep -Fq 'package-ecosystem: github-actions' "$dependabot"
grep -Fq 'target-branch: dev' "$dependabot"
grep -Fq 'interval: weekly' "$dependabot"

grep -Fq 'release-rc:' "$root_makefile"
grep -Fq 'release-stable:' "$root_makefile"
grep -Fq 'gh workflow run release-candidate.yml --ref "release/v$${VERSION}" -f "rc_number=$${RC}"' "$root_makefile"
grep -Fq 'gh workflow run release-stable.yml --ref main -f "version=$${VERSION}" -f "accepted_rc_tag=v$${VERSION}-rc.$${RC}"' "$root_makefile"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/no-gh-bin"
cat >"$work/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == auth && "${2:-}" == status ]]; then
  exit "${GH_AUTH_EXIT:-0}"
fi
printf '%s\n' "$*" >>"$GH_CALLS"
SH
chmod 0755 "$work/bin/gh"

GH_CALLS="$work/rc.calls" PATH="$work/bin:$PATH" \
  make --no-print-directory -s -C "$REPO" release-rc VERSION=1.2.3 RC=4
grep -Fxq 'workflow run release-candidate.yml --ref release/v1.2.3 -f rc_number=4' "$work/rc.calls"

GH_CALLS="$work/stable.calls" PATH="$work/bin:$PATH" \
  make --no-print-directory -s -C "$REPO" release-stable VERSION=1.2.3 RC=4
grep -Fxq 'workflow run release-stable.yml --ref main -f version=1.2.3 -f accepted_rc_tag=v1.2.3-rc.4' "$work/stable.calls"

for arguments in \
  'release-rc VERSION= RC=1' \
  'release-rc VERSION=1.2 RC=1' \
  'release-rc VERSION=1.2.3 RC=0' \
  'release-stable VERSION=1.2.3 RC=invalid'; do
  if GH_CALLS="$work/invalid.calls" PATH="$work/bin:$PATH" \
    make --no-print-directory -s -C "$REPO" $arguments >/dev/null 2>&1; then
    echo "[release-workflow-contract][ERROR] invalid release arguments accepted: $arguments" >&2
    exit 1
  fi
done
test ! -s "$work/invalid.calls"

for value in \
  '1.2.3; touch injected' \
  '1.2.3"; touch injected; echo "' \
  '1.2.3$(touch injected)'; do
  if GH_CALLS="$work/injection.calls" PATH="$work/bin:$PATH" \
    make --no-print-directory -s -C "$work" -f "$root_makefile" \
      release-rc VERSION="$value" RC=1 >/dev/null 2>&1; then
    echo "[release-workflow-contract][ERROR] unsafe VERSION accepted: $value" >&2
    exit 1
  fi
done
test ! -e "$work/injected"
test ! -s "$work/injection.calls"

if GH_CALLS="$work/auth.calls" GH_AUTH_EXIT=1 PATH="$work/bin:$PATH" \
  make --no-print-directory -s -C "$REPO" release-rc VERSION=1.2.3 RC=1 >/dev/null 2>&1; then
  echo "[release-workflow-contract][ERROR] unauthenticated gh accepted" >&2
  exit 1
fi
test ! -s "$work/auth.calls"

ln -s "$(command -v grep)" "$work/no-gh-bin/grep"
if GH_CALLS="$work/missing.calls" PATH="$work/no-gh-bin" \
  /usr/bin/make --no-print-directory -s -C "$REPO" release-rc VERSION=1.2.3 RC=1 \
    >"$work/missing.out" 2>"$work/missing.err"; then
  echo "[release-workflow-contract][ERROR] missing gh accepted" >&2
  exit 1
fi
grep -Fq 'GitHub CLI is required' "$work/missing.err"
test ! -e "$work/missing.calls"

echo "[release-workflow-contract] ok"
