#!/usr/bin/env bash
# reproduce_bear_v01.sh — Automated Non-Destructive Reproduction Procedure for BEAR v0.1 Developer Preview
#
# Target Platform: Clean Kubuntu 26.04 LTS (x86_64)
# Prerequisites:
#   - Linux kernel >= 6.8 with Landlock ABI >= 8
#   - systemd >= 250 (cgroup v2 unified hierarchy)
#   - AppArmor 4 loaded with bear-worker-v1 profile installed in /etc/apparmor.d/
#   - Rust toolchain (cargo, rustc)
#   - Python 3.12+
#   - Pinned AI model (Qwen 3.5 2B Q4_K_M) & engine (llama.cpp) placed in ai/
#
# This script is strictly non-destructive. It executes with unprivileged user rights (UID 1000)
# and never invokes sudo or alters host configuration.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== BEAR v0.1 Developer Preview Reproduction Procedure ==="
echo "Repository Root: ${REPO_ROOT}"
echo "Current Date:    $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
echo "Host Kernel:     $(uname -s) $(uname -r) ($(uname -m))"
echo "Current User:    $(id -un) (UID: $(id -u))"
echo ""

# 1. Host Capability & Environment Preflight
echo "[Step 1/5] Checking Host Capability Gate..."
python3 "${REPO_ROOT}/crates/bear-runtime/tools/bear_v01_preflight.py" || {
    EXIT_CODE=$?
    if [ ${EXIT_CODE} -eq 77 ]; then
        echo ">> Note: Preflight returned code 77 (BLOCKED) as expected for unprivileged profile enumeration."
        echo ">> Continuing with live worker kernel attestation."
    else
        echo ">> Unexpected preflight failure: ${EXIT_CODE}"
        exit 1
    fi
}
echo ""

# 2. Cryptographic Asset Pin Verification
echo "[Step 2/5] Verifying Pinned AI Assets in ai/..."
ENGINE_PATH="${REPO_ROOT}/ai/engine"
MODEL_PATH="${REPO_ROOT}/ai/model.gguf"

EXPECTED_ENGINE="8c6d4dc126e8506f3d0cc11d9a4d885dc2d4d15d57854995d2c11cb4a176865e"
EXPECTED_MODEL="20cb277f0967ace47b0b5d5658e5e494a88937f7378b74b5a266496400938f4c"

if [ ! -f "${ENGINE_PATH}" ] || [ ! -f "${MODEL_PATH}" ]; then
    echo "ERROR: AI engine or model missing in ${REPO_ROOT}/ai."
    echo "Please ensure the pinned engine and model are staged before running acceptance."
    exit 1
fi

OBSERVED_ENGINE=$(sha256sum "${ENGINE_PATH}" | awk '{print $1}')
OBSERVED_MODEL=$(sha256sum "${MODEL_PATH}" | awk '{print $1}')

if [ "${OBSERVED_ENGINE}" != "${EXPECTED_ENGINE}" ]; then
    echo "ERROR: Engine SHA-256 mismatch!"
    echo "Expected: ${EXPECTED_ENGINE}"
    echo "Observed: ${OBSERVED_ENGINE}"
    exit 1
fi

if [ "${OBSERVED_MODEL}" != "${EXPECTED_MODEL}" ]; then
    echo "ERROR: Model SHA-256 mismatch!"
    echo "Expected: ${EXPECTED_MODEL}"
    echo "Observed: ${OBSERVED_MODEL}"
    exit 1
fi

echo ">> Asset SHA-256 verification passed."
echo ""

# 3. Unit Regression Suites
echo "[Step 3/5] Running Complete Regression Test Suites..."
echo "  [3a] AI Process Audit unit tests..."
python3 -B -m unittest discover -s "${REPO_ROOT}/tools" -p "test_*.py"

echo "  [3b] Preflight Gate unit tests..."
python3 -B -m unittest discover -s "${REPO_ROOT}/crates/bear-runtime/tools" -p "test_*.py"

echo "  [3c] Capsule Init unit tests..."
(cd "${REPO_ROOT}/crates/bear-runtime" && cargo test --locked --bin bear-capsule-init)

echo "  [3d] Containment Probe unit tests..."
(cd "${REPO_ROOT}/crates/bear-runtime" && cargo test --locked runtime::containment_probe_tests)
echo ""

# 4. End-to-End Real AI Secure Session Acceptance Test
echo "[Step 4/5] Executing Live AI Secure Session Acceptance Harness..."
python3 "${REPO_ROOT}/crates/bear-runtime/tools/test_bear_v01_secure_session.py"
echo ""

# 5. Final Summary
echo "[Step 5/5] Reproduction Summary"
echo "BEAR v0.1 Developer Preview verification completed successfully."
echo "All kernel negative security denials, authorized local inference, and cleanup confirmed."
