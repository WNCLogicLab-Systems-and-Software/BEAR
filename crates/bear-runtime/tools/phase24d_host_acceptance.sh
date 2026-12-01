#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CRATE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd "${CRATE_DIR}/../.." && pwd -P)"
cd "${CRATE_DIR}"

SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE_ROOT="${BEAR_ACCEPTANCE_EVIDENCE_ROOT:-${CRATE_DIR}/target/phase24d-acceptance}"
EVIDENCE_DIR="${EVIDENCE_ROOT}/${STAMP}-${SHA:0:12}"
mkdir -p "${EVIDENCE_DIR}"
RESULTS="${EVIDENCE_DIR}/results.tsv"
: >"${RESULTS}"

PASS=0
FAIL=0
BLOCKED=0
declare -a FAILURES=()

cleanup_acceptance_units() {
    local unit
    while read -r unit _; do
        [[ -z "${unit}" ]] && continue
        systemctl --user stop "${unit}" >/dev/null 2>&1 || true
        systemctl --user reset-failed "${unit}" >/dev/null 2>&1 || true
    done < <(systemctl --user list-units --all 'bear-worker-*' --no-legend 2>/dev/null || true)
}

cleanup() {
    cleanup_acceptance_units
}
trap cleanup EXIT INT TERM

record_result() {
    local id="$1" name="$2" result="$3" log="$4"
    printf '%s\t%s\t%s\t%s\n' "${id}" "${result}" "${name}" "${log}" >>"${RESULTS}"
}

run_case() {
    local id="$1" name="$2"
    shift 2
    local safe_id="${id//[^A-Za-z0-9_.-]/_}"
    local log="${EVIDENCE_DIR}/${safe_id}.log"
    printf '[%s] %s ... ' "${id}" "${name}"
    if "$@" >"${log}" 2>&1; then
        echo "PASS"
        PASS=$((PASS + 1))
        record_result "${id}" "${name}" "PASS" "${log}"
        return 0
    fi
    echo "FAIL"
    FAIL=$((FAIL + 1))
    FAILURES+=("${id} ${name}")
    record_result "${id}" "${name}" "FAIL" "${log}"
    grep -E 'assertion.*failed|panicked at|BEAR_ACCEPTANCE_REPORT=' "${log}" | tail -n 8 || true
    return 1
}

block() {
    local reason="$1"
    echo "BLOCKED: ${reason}" | tee -a "${EVIDENCE_DIR}/BLOCKED.txt"
    BLOCKED=1
}

echo "Phase 2.4D first-workflow real-host acceptance"
echo "Evidence: ${EVIDENCE_DIR}"
echo "HEAD: ${SHA}"

cleanup_acceptance_units

HOST_STATUS_BEFORE="$(git -C "${REPO_ROOT}" status --short)"
HOST_HEAD_BEFORE="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
{
    echo "sha=${SHA}"
    echo "branch=$(git -C "${REPO_ROOT}" branch --show-current)"
    echo "kernel=$(uname -srmo)"
    echo "systemd=$(systemctl --version | head -n1)"
    echo "uid=$(id -u)"
    echo "cgroup_fs=$(stat -fc %T /sys/fs/cgroup 2>/dev/null || true)"
    echo "host_head_before=${HOST_HEAD_BEFORE}"
    echo "host_status_before=${HOST_STATUS_BEFORE}"
    echo "statememory_live=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/logiclab/statememory/live.sock"
    echo "statememory_provenance=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/logiclab/statememory/bear-provenance.sock"
} >"${EVIDENCE_DIR}/host-preflight.txt" 2>&1

if [[ -n "${HOST_STATUS_BEFORE}" ]]; then
    block "worktree is not clean"
fi
if [[ ! -r /sys/fs/cgroup/cgroup.controllers ]]; then
    block "cgroup v2 controllers are unavailable"
fi
if ! systemctl --user show-environment >/dev/null 2>&1; then
    block "user systemd manager is unavailable"
fi
if [[ ! -f /etc/apparmor.d/bear-worker-v1 ]]; then
    block "installed AppArmor profile is missing"
elif ! cmp -s "${REPO_ROOT}/security/apparmor/bear-worker-v1" /etc/apparmor.d/bear-worker-v1; then
    block "installed AppArmor profile differs from repository source"
fi
if [[ ! -d /workspace ]]; then
    block "/workspace strict-capsule mount point is missing"
fi

RUNTIME_ROOT="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
if [[ ! -S "${RUNTIME_ROOT}/logiclab/statememory/live.sock" ]]; then
    block "StateMemory live.sock is unavailable; direct-socket denial cannot be proved"
fi
if [[ ! -S "${RUNTIME_ROOT}/logiclab/statememory/bear-provenance.sock" ]]; then
    block "StateMemory bear-provenance.sock is unavailable; direct-socket denial cannot be proved"
fi

if (( BLOCKED != 0 )); then
    exit 77
fi

if ! cargo build --locked --bin bear-capsule-init >"${EVIDENCE_DIR}/build-capsule-init.log" 2>&1; then
    block "bear-capsule-init failed to build"
    exit 77
fi

run_case "01" "first workflow returns bounded result and preserves host" \
    cargo test --locked \
    runtime::capsule_manager_tests::capsule_manager_real_phase24d_first_workflow_returns_bounded_result_and_preserves_host \
    -- --ignored --exact --nocapture

run_case "02" "malformed private result rejected after completion" \
    cargo test --locked \
    runtime::capsule_manager_tests::capsule_manager_real_phase24d_malformed_result_is_rejected_and_torn_down \
    -- --ignored --exact --nocapture

run_case "03a" "result import waits for trusted worker completion" \
    cargo test --locked \
    runtime::capsule_manager_tests::capsule_manager_collects_result_only_after_trusted_worker_completion \
    -- --exact --nocapture

run_case "03b" "live descendant blocks result import" \
    cargo test --locked \
    runtime::capsule_manager_tests::capsule_manager_refuses_result_while_untrusted_descendant_remains_live \
    -- --exact --nocapture

run_case "04" "worker A cannot read write or connect to worker B" \
    cargo test --locked \
    runtime::capsule_manager_tests::capsule_manager_real_phase24d_cross_capsule_paths_and_endpoint_are_denied \
    -- --ignored --exact --nocapture

run_case "05" "no shared writable host temporary resource" \
    cargo test --locked \
    runtime::capsule_manager_tests::capsule_manager_real_phase24d_private_tmp_is_not_shared_with_host \
    -- --ignored --exact --nocapture

run_case "06" "StateMemory and host abstract Unix sockets unavailable" \
    cargo test --locked \
    runtime::capsule_manager_tests::capsule_manager_real_phase24d_host_socket_edges_are_denied \
    -- --ignored --exact --nocapture

run_case "07a" "outside declared communication edge consumes zero uses" \
    cargo test --locked \
    runtime::capability_authority_tests::managed_worker_authority_valid_credential_outside_declared_edge_consumes_zero_uses \
    -- --exact --nocapture

run_case "07b" "stale communication session consumes zero uses" \
    cargo test --locked \
    runtime::capability_authority_tests::managed_worker_authority_rejects_unbound_or_stale_communication_session_without_consuming_use \
    -- --exact --nocapture

cleanup_acceptance_units

LEFTOVERS="$(systemctl --user list-units --all 'bear-worker-*' --no-legend 2>/dev/null || true)"
printf '%s\n' "${LEFTOVERS}" >"${EVIDENCE_DIR}/leftover-units.txt"
if [[ -n "${LEFTOVERS}" ]]; then
    echo "[cleanup] zero leftover bear-worker units ... FAIL"
    FAIL=$((FAIL + 1))
    FAILURES+=("cleanup leftover bear-worker units")
    record_result "cleanup" "zero leftover bear-worker units" "FAIL" "${EVIDENCE_DIR}/leftover-units.txt"
else
    echo "[cleanup] zero leftover bear-worker units ... PASS"
    PASS=$((PASS + 1))
    record_result "cleanup" "zero leftover bear-worker units" "PASS" "${EVIDENCE_DIR}/leftover-units.txt"
fi

HOST_HEAD_AFTER="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
HOST_STATUS_AFTER="$(git -C "${REPO_ROOT}" status --short)"
{
    echo "host_head_after=${HOST_HEAD_AFTER}"
    echo "host_status_after=${HOST_STATUS_AFTER}"
} >"${EVIDENCE_DIR}/host-postflight.txt"

if [[ "${HOST_HEAD_AFTER}" != "${HOST_HEAD_BEFORE}" || "${HOST_STATUS_AFTER}" != "${HOST_STATUS_BEFORE}" ]]; then
    echo "[host] repository and Git metadata unchanged ... FAIL"
    FAIL=$((FAIL + 1))
    FAILURES+=("host repository changed")
    record_result "host" "host repository and Git metadata unchanged" "FAIL" "${EVIDENCE_DIR}/host-postflight.txt"
else
    echo "[host] repository and Git metadata unchanged ... PASS"
    PASS=$((PASS + 1))
    record_result "host" "host repository and Git metadata unchanged" "PASS" "${EVIDENCE_DIR}/host-postflight.txt"
fi

{
    echo "HEAD=${SHA}"
    echo "PASS=${PASS}"
    echo "FAIL=${FAIL}"
    echo "BLOCKED=${BLOCKED}"
    echo "evidence=${EVIDENCE_DIR}"
    if (("${#FAILURES[@]}")); then
        printf 'failure=%s\n' "${FAILURES[@]}"
    fi
} | tee "${EVIDENCE_DIR}/summary.txt"

if (( FAIL != 0 || BLOCKED != 0 )); then
    exit 1
fi

echo "PASS: Phase 2.4D first-workflow real-host acceptance completed."
