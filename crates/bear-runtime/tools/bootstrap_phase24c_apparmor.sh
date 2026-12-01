#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run this trusted bootstrap with sudo:"
    echo "  sudo bash crates/bear-runtime/tools/bootstrap_phase24c_apparmor.sh"
    exit 77
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd -P)"
SOURCE="${REPO_ROOT}/security/apparmor/bear-worker-v1"
DESTINATION="/etc/apparmor.d/bear-worker-v1"
WORKSPACE_MOUNTPOINT="/workspace"

if [[ ! -f "${SOURCE}" ]]; then
    echo "Missing repository AppArmor profile: ${SOURCE}" >&2
    exit 1
fi

if ! command -v apparmor_parser >/dev/null 2>&1; then
    echo "apparmor_parser is required." >&2
    exit 1
fi

if [[ -L "${WORKSPACE_MOUNTPOINT}" ]]; then
    echo "${WORKSPACE_MOUNTPOINT} must not be a symlink." >&2
    exit 1
fi

if [[ -e "${WORKSPACE_MOUNTPOINT}" && ! -d "${WORKSPACE_MOUNTPOINT}" ]]; then
    echo "${WORKSPACE_MOUNTPOINT} exists but is not a directory." >&2
    exit 1
fi

if [[ -d "${WORKSPACE_MOUNTPOINT}" ]] \
   && find "${WORKSPACE_MOUNTPOINT}" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
    echo "${WORKSPACE_MOUNTPOINT} is not empty; refusing to claim an existing host directory." >&2
    exit 1
fi

echo "Creating dedicated strict-capsule mount point..."
install -d -o root -g root -m 0755 "${WORKSPACE_MOUNTPOINT}"

if [[ "$(stat -c '%u:%g:%a' "${WORKSPACE_MOUNTPOINT}")" != "0:0:755" ]]; then
    echo "${WORKSPACE_MOUNTPOINT} does not have the required root:root 0755 ownership/mode." >&2
    exit 1
fi

echo "Validating repository policy without loading it..."
apparmor_parser -Q -K "${SOURCE}"

echo "Installing exact BEAR worker profile..."
install -o root -g root -m 0644 "${SOURCE}" "${DESTINATION}"

echo "Loading/replacing bear-worker-v1..."
apparmor_parser -r -K "${DESTINATION}"

if ! cmp -s "${SOURCE}" "${DESTINATION}"; then
    echo "Installed AppArmor profile does not match repository source." >&2
    exit 1
fi

if ! grep -q '^bear-worker-v1 ' /sys/kernel/security/apparmor/profiles; then
    echo "bear-worker-v1 was not observed in the loaded AppArmor policy." >&2
    exit 1
fi

echo "PASS: bear-worker-v1 is installed exactly and loaded."
echo "PASS: /workspace is an empty root-owned strict-capsule mount point."
