#!/usr/bin/env bash
# package_bear_dp1.sh — Package BEAR Standalone Developer Preview Distribution Candidate
#
# Generates a standalone tarball, per-file SHA-256 manifest, and build provenance.
# Strictly non-publishing: writes artifacts solely to local dist/ directory.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CARGO_MANIFEST="${REPO_ROOT}/crates/bear-runtime/Cargo.toml"
DIST_DIR="${REPO_ROOT}/dist"

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${CARGO_MANIFEST}" | head -n1)"
if [[ -z "${VERSION}" ]]; then
    echo "ERROR: Could not read canonical version from ${CARGO_MANIFEST}" >&2
    exit 1
fi

PKG_NAME="bear-v${VERSION}"
STAGING_DIR="${DIST_DIR}/${PKG_NAME}"

GIT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse --verify HEAD)"
GIT_TREE="$(git -C "${REPO_ROOT}" rev-parse --verify HEAD^{tree})"
GIT_BRANCH="$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD)"
GIT_STATUS="$(git -C "${REPO_ROOT}" status --porcelain)"
if [[ -n "${GIT_STATUS}" ]]; then
    echo "ERROR: Release packaging requires a clean Git worktree." >&2
    exit 1
fi
WORKTREE_CLEAN="true"

# This source-only proposal withholds artwork; the explicit ancillary map excludes it.

echo "=== BEAR Standalone Distribution Packaging ==="
echo "Repository: ${REPO_ROOT}"
echo "Version:    ${VERSION}"
echo "Package:    ${PKG_NAME}"
echo "Commit:     ${GIT_COMMIT} (clean=${WORKTREE_CLEAN})"
echo "Staging:    ${STAGING_DIR}"

# 1. Build release binaries with exact embedded source revision
echo "[1/6] Building release binaries (bear and bear-capsule-init)..."
# Remap source/registry paths in panic/debug metadata before redistribution.
# Encoded flags preserve whitespace in build roots and existing caller flags.
BUILD_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS:-}"
if [[ -z "${BUILD_RUSTFLAGS}" && -n "${RUSTFLAGS:-}" ]]; then
    read -r -a flag_words <<< "${RUSTFLAGS}"
    printf -v BUILD_RUSTFLAGS '%s\x1f' "${flag_words[@]}"
    BUILD_RUSTFLAGS="${BUILD_RUSTFLAGS%$'\x1f'}"
fi
for remap in \
    "--remap-path-prefix=${HOME}=/build/user" \
    "--remap-path-prefix=${REPO_ROOT}=/usr/src/bear" \
    "--remap-path-prefix=${CARGO_HOME:-${HOME}/.cargo}=/usr/src/cargo"; do
    BUILD_RUSTFLAGS+="${BUILD_RUSTFLAGS:+$'\x1f'}${remap}"
done
WORKBENCH_SOURCE_REVISION="${GIT_COMMIT}" CARGO_ENCODED_RUSTFLAGS="${BUILD_RUSTFLAGS}" cargo build \
    --manifest-path "${CARGO_MANIFEST}" \
    --release \
    --locked \
    --offline \
    --bin bear \
    --bin bear-capsule-init

# 2. Validate required containment and documentation artifacts exist before staging
echo "[2/6] Verifying required binaries, containment configs, and docs..."
CORE_BIN="${REPO_ROOT}/target/release/bear"
INIT_BIN="${REPO_ROOT}/target/release/bear-capsule-init"
APPARMOR_SRC="${REPO_ROOT}/security/apparmor/bear-worker-v1"
SYSTEMD_SVC="${REPO_ROOT}/packaging/systemd/bear.service"
SYSTEMD_SOCK="${REPO_ROOT}/packaging/systemd/bear.socket"

REQUIRED_FILES=(
    "${CORE_BIN}"
    "${INIT_BIN}"
    "${APPARMOR_SRC}"
    "${SYSTEMD_SVC}"
    "${SYSTEMD_SOCK}"
    "${REPO_ROOT}/docs/release/QUICKSTART.md"
    "${REPO_ROOT}/tools/recover_safe_mode.py"
    "${REPO_ROOT}/docs/release/SAFE_MODE_RECOVERY.md"
    "${REPO_ROOT}/docs/release/REMOVAL.md"
    "${REPO_ROOT}/docs/release/BEAR_STANDALONE_DEVELOPER_PREVIEW.md"
    "${REPO_ROOT}/docs/release/BEAR_DP1_BASELINE.md"
    "${REPO_ROOT}/docs/release/SUPPORTED_HOSTS.md"
    "${REPO_ROOT}/docs/release/RELEASE_NOTES_v${VERSION}.md"
    "${REPO_ROOT}/docs/architecture/BEAR_TRUST_BOUNDARY.md"
    "${REPO_ROOT}/LICENSE"
    "${REPO_ROOT}/NOTICE"
    "${REPO_ROOT}/LICENSE_STATUS.md"
    "${REPO_ROOT}/SECURITY.md"
    "${REPO_ROOT}/CONTRIBUTING.md"
    "${REPO_ROOT}/CODE_OF_CONDUCT.md"
    "${REPO_ROOT}/docs/legal/COMMERCIAL_LICENSING.md"
    "${REPO_ROOT}/THIRD_PARTY_NOTICES.md"
    "${REPO_ROOT}/docs/legal/dependencies/sbom.cdx.json"
    "${REPO_ROOT}/docs/legal/dependencies/README.md"
)

for req in "${REQUIRED_FILES[@]}"; do
    if [[ ! -f "${req}" ]]; then
        echo "ERROR: Missing required package input: ${req}" >&2
        exit 1
    fi
done

# 3. Stage documented distribution layout
echo "[3/6] Staging distribution layout..."
mkdir -p "${DIST_DIR}"
rm -rf "${STAGING_DIR}"
mkdir -p "${STAGING_DIR}"/{bin,security/apparmor,systemd,docs/release,docs/architecture}

mkdir -p "${STAGING_DIR}/tools"
cp "${CORE_BIN}" "${STAGING_DIR}/bin/bear"
chmod 0755 "${STAGING_DIR}/bin/bear"
ln -sf "bear" "${STAGING_DIR}/bin/bear-core"
ln -sf "bear" "${STAGING_DIR}/bin/intelligence-core"

cp "${INIT_BIN}" "${STAGING_DIR}/bin/bear-capsule-init"
chmod 0755 "${STAGING_DIR}/bin/bear-capsule-init"

if [[ ! -x "${STAGING_DIR}/bin/bear-capsule-init" ]]; then
    echo "ERROR: Discovery invariant failed: ${STAGING_DIR}/bin/bear-capsule-init is not executable" >&2
    exit 1
fi

# Exact reviewed closure: no recursive docs/assets directory copying.
python3 "${REPO_ROOT}/tools/stage_package_inputs.py" \
    "${REPO_ROOT}" "${STAGING_DIR}" "${REPO_ROOT}/packaging/binary-files.tsv"
chmod 0644 "${STAGING_DIR}/security/apparmor/bear-worker-v1" \
    "${STAGING_DIR}/systemd/bear.service" "${STAGING_DIR}/systemd/bear.socket"

cat << EOF > "${STAGING_DIR}/LIMITATIONS.md"
# BEAR Standalone Developer Preview (${VERSION}) — Explicit Limitations

1. **Worker Execution Disabled/Gated:** Autonomous background worker execution
   (\`worker.propose\`, \`worker.run\`, \`worker.report\`, \`worker.stop\`,
   \`worker.quarantine\`) fails closed with \`PermissionDenied\` in DP1 pending
   formal Phase 3 / Assignment 04 qualification.
2. **Privileged Host Acceptance Separate:** Automated repository gates do not execute
   the 18 ignored real-host containment tests or install root-level AppArmor/systemd
   components automatically.
3. **Systemd User-Manager Activation:** The preceding 03C source and exact package
   passed actual user-manager activation, stop/restart and post-reboot operation on
   one disposable Ubuntu 26.04.1 guest. This newly built package requires its own
   acceptance; see \`docs/release/03C_QUALIFICATION_RECORD.md\`.
4. **Clean-Host Portability:** The 03C result is bounded to the tested guest and
   exact archive; it does not qualify every supported Linux environment or new bytes.
5. **Direct Service Lifecycle & Stale Socket Rule:** Direct \`bear --service\` supports
   orderly \`SIGTERM\`/\`SIGINT\` shutdown (\`clean_shutdown=true\`, identity-pinned
   socket cleanup, exit \`0\`). Unexpected termination (\`SIGKILL\`) leaves
   \`clean_shutdown=false\` and any stale socket intact (\`stale BEAR Surface socket
   requires manual cleanup\`), advancing \`RECOVERING\` and triggering \`SAFE_MODE\`
   after 3 consecutive unclean boots. Interactive Ctrl-C is unclean; use exit or EOF.
   See \`docs/release/SAFE_MODE_RECOVERY.md\` for an explicit operator retry.
   Direct socket cleanup pins the filesystem node
   with an \`O_PATH\` descriptor; binding/acquisition and check-then-unlink require a
   trusted runtime-directory namespace without concurrent owner/privileged mutation.
   Mode \`0700\` does not exclude same-UID interference, and cleanup is not race-free
   against arbitrary same-UID writers. See \`docs/architecture/BEAR_TRUST_BOUNDARY.md\`.
6. **Doctor Exit Codes (Prerequisites Only):** \`bear doctor\` exits \`0\` when all
   prerequisite checks pass (\`failures == 0 && unverified == 0\`), \`1\` on failure,
   and \`2\` when checks such as unreadable AppArmor securityfs are \`UNVERIFIED\`;
   always reports \`CONTAINMENT NOT EXECUTION-VERIFIED\`.
7. **Workspace Git Probe Scope (Not Universal Containment):** Direct workspace inspection
   enforces root-to-workspace \`openat(..., O_NOFOLLOW)\` + exclusive-UPG trust checks
   and bounded regular-file reads; it does not provide universal filesystem containment,
   and packed Git references (\`packed-refs\`) or external \`.git\` worktrees are
   unsupported in DP1.
8. **No Live Telemetry / Live Inference Certification:** Hardware capability reporting
   uses approved machine profile baselines and BEAR resource budgets; local AI models
   are inspected read-only without verifying live generation.
9. **Distribution Status:** Public developer preview preparation only. Publication requires
   separate owner authorization. External contribution intake is closed.
   No private alpha is planned. This policy does not modify license permissions.
EOF

cat << EOF > "${STAGING_DIR}/README.md"
# BEAR Standalone Developer Preview (v${VERSION})

B.E.A.R. (**Bounded Execution & Authorization Runtime**)

*Intelligence with boundaries.* A WNC LogicLab product.

An experimental, local-first capability-governed AI execution runtime for Linux
with experimental containment research (\`x86_64\`, \`glibc >= 2.39\`, Linux \`>= 6.8\`).

Project-owned material is source-available under [PolyForm Noncommercial License 1.0.0](LICENSE).
See [NOTICE](NOTICE) and [commercial licensing](docs/legal/COMMERCIAL_LICENSING.md).
Third-party materials retain their applicable upstream terms.

## Package Layout

\`\`\`text
${PKG_NAME}/
├── bin/
│   ├── bear                 -> Primary BEAR standalone executable
│   ├── bear-core            -> Symlink to bear
│   ├── intelligence-core    -> Symlink to bear
│   └── bear-capsule-init    -> Stage-2 capsule Landlock/containment initializer
├── tools/
│   └── recover_safe_mode.py  -> Explicit offline forced-SafeMode recovery
├── security/
│   └── apparmor/
│       └── bear-worker-v1   -> Optional AppArmor profile (manual admin install only)
├── systemd/
│   ├── bear.service         -> Optional standalone systemd user service template
│   └── bear.socket          -> Optional standalone systemd user socket template
├── docs/
│   ├── architecture/
│   │   └── BEAR_TRUST_BOUNDARY.md
│   └── release/
│       ├── QUICKSTART.md
│       ├── REMOVAL.md
│       ├── BEAR_STANDALONE_DEVELOPER_PREVIEW.md
│       ├── BEAR_DP1_BASELINE.md
│       ├── SUPPORTED_HOSTS.md
│       └── RELEASE_NOTES_v${VERSION}.md
├── LIMITATIONS.md
├── LICENSE
├── NOTICE
├── LICENSE_STATUS.md
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
├── THIRD_PARTY_NOTICES.md
├── PROVENANCE.json
└── SHA256SUMS.txt
\`\`\`

Use the extracted \`./bin/bear\` path; an unrelated Linux tool also uses the
command name \`bear\`. Optional installation requires the conflict checks in
the quickstart. Do not overwrite or shadow another product.

Start with [\`docs/release/QUICKSTART.md\`](docs/release/QUICKSTART.md) and
[\`LIMITATIONS.md\`](LIMITATIONS.md).
EOF

BUILD_DATE="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
RUSTC_VERSION="$(rustc --version)"
BEAR_SHA256="$(sha256sum "${STAGING_DIR}/bin/bear" | awk '{print $1}')"
INIT_SHA256="$(sha256sum "${STAGING_DIR}/bin/bear-capsule-init" | awk '{print $1}')"

cat << EOF > "${STAGING_DIR}/PROVENANCE.json"
{
  "package": "${PKG_NAME}",
  "version": "${VERSION}",
  "git_commit": "${GIT_COMMIT}",
  "git_tree": "${GIT_TREE}",
  "git_branch": "${GIT_BRANCH}",
  "worktree_clean": ${WORKTREE_CLEAN},
  "build_timestamp_utc": "${BUILD_DATE}",
  "rustc_version": "${RUSTC_VERSION}",
  "target_triple": "x86_64-unknown-linux-gnu",
  "apparmor_profile": "security/apparmor/bear-worker-v1",
  "binaries": {
    "bin/bear": "${BEAR_SHA256}",
    "bin/bear-capsule-init": "${INIT_SHA256}"
  }
}
EOF

# Generate per-file SHA256SUMS.txt inside staging directory
(
    cd "${STAGING_DIR}"
    find . -type f ! -name "SHA256SUMS.txt" | sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS.txt
)

# 4. Create Tarball
echo "[4/6] Creating compressed tarball..."
rm -f "${DIST_DIR}/${PKG_NAME}.tar.gz" "${DIST_DIR}/${PKG_NAME}.sha256"
tar -C "${DIST_DIR}" -czf "${DIST_DIR}/${PKG_NAME}.tar.gz" "${PKG_NAME}"

# 5. Generate Archive SHA-256 Manifest
echo "[5/6] Generating archive checksum manifest..."
(
    cd "${DIST_DIR}"
    sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.sha256"
)

# 6. Verify archive extraction, checksums, and non-mutating CLI commands in disposable storage
echo "[6/6] Verifying archive extraction, checksums, and CLI in disposable storage..."
TEST_TMPDIR="$(mktemp -d "/tmp/bear-dp1-pkg-test-XXXXXX")"
trap 'rm -rf "${TEST_TMPDIR}"' EXIT

tar -xzf "${DIST_DIR}/${PKG_NAME}.tar.gz" -C "${TEST_TMPDIR}"
EXTRACTED_ROOT="${TEST_TMPDIR}/${PKG_NAME}"

(
    cd "${EXTRACTED_ROOT}"
    sha256sum -c SHA256SUMS.txt >/dev/null
)

# Verify the packaged legal files are the exact approved source copies.
for legal in LICENSE NOTICE LICENSE_STATUS.md THIRD_PARTY_NOTICES.md SECURITY.md CONTRIBUTING.md CODE_OF_CONDUCT.md \
    docs/legal/COMMERCIAL_LICENSING.md docs/legal/dependencies/sbom.cdx.json; do
    cmp -- "${REPO_ROOT}/${legal}" "${EXTRACTED_ROOT}/${legal}"
done

cmp -- "${REPO_ROOT}/tools/recover_safe_mode.py" "${EXTRACTED_ROOT}/tools/recover_safe_mode.py"

test -x "${EXTRACTED_ROOT}/bin/bear" || { echo "ERROR: bin/bear missing" >&2; exit 1; }
test -L "${EXTRACTED_ROOT}/bin/bear-core" || { echo "ERROR: bin/bear-core symlink missing" >&2; exit 1; }
test -L "${EXTRACTED_ROOT}/bin/intelligence-core" || { echo "ERROR: bin/intelligence-core symlink missing" >&2; exit 1; }
test -x "${EXTRACTED_ROOT}/bin/bear-capsule-init" || { echo "ERROR: bin/bear-capsule-init missing" >&2; exit 1; }

VERSION_OUTPUT="$("${EXTRACTED_ROOT}/bin/bear" --version)"
echo "Extracted binary --version:"
echo "${VERSION_OUTPUT}"
if [[ "${VERSION_OUTPUT}" != *"${VERSION}"* || "${VERSION_OUTPUT}" != *"source_revision=${GIT_COMMIT}"* ]]; then
    echo "ERROR: Embedded version/source_revision mismatch in extracted bin/bear" >&2
    exit 1
fi

RECOVERY_STATUS="$(BEAR_STATE_DIR="${TEST_TMPDIR}/state" "${EXTRACTED_ROOT}/bin/bear" --recovery-status)"
echo "Extracted binary --recovery-status:"
echo "${RECOVERY_STATUS}"

set +e
DOCTOR_JSON="$(BEAR_STATE_DIR="${TEST_TMPDIR}/state" "${EXTRACTED_ROOT}/bin/bear" doctor --json)"
DOCTOR_RC=$?
set -e
echo "Extracted binary doctor --json exit=${DOCTOR_RC}"
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["bear_version"]==sys.argv[2]; assert d["source_revision"]==sys.argv[3]' "${DOCTOR_JSON}" "${VERSION}" "${GIT_COMMIT}"

echo ""
echo "=== Archive Checksum ==="
cat "${DIST_DIR}/${PKG_NAME}.sha256"
echo ""
echo "=== Packaging & Verification Successful (Non-Publishing Candidate) ==="
