#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
CRATE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd "${CRATE_DIR}/../.." && pwd -P)"
cd "${CRATE_DIR}"

SHA="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
EVIDENCE_ROOT="${BEAR_ACCEPTANCE_EVIDENCE_ROOT:-${CRATE_DIR}/target/phase24c-acceptance}"
EVIDENCE_DIR="${EVIDENCE_ROOT}/${STAMP}-${SHA:0:12}"
mkdir -p "${EVIDENCE_DIR}"
RESULTS="${EVIDENCE_DIR}/results.tsv"
: >"${RESULTS}"

PASS=0
FAIL=0
BLOCKED=0
declare -a FAILURES=()

FIXTURE_ROOT="${HOME}/.cache/bear-phase24c-acceptance-$$"
STATE_ROOT=""
HOST_LISTENER_PID=""
HOST_SECRET_FD=""

cleanup_acceptance_units() {
    local unit
    while read -r unit _; do
        [[ -z "${unit}" ]] && continue
        systemctl --user stop "${unit}" >/dev/null 2>&1 || true
        systemctl --user reset-failed "${unit}" >/dev/null 2>&1 || true
    done < <(systemctl --user list-units --all 'bear-worker-phase24c-acceptance-*' --no-legend 2>/dev/null || true)
}

cleanup() {
    if [[ -n "${HOST_LISTENER_PID}" ]]; then
        kill "${HOST_LISTENER_PID}" >/dev/null 2>&1 || true
        wait "${HOST_LISTENER_PID}" >/dev/null 2>&1 || true
    fi
    if [[ -n "${HOST_SECRET_FD}" ]]; then
        eval "exec ${HOST_SECRET_FD}<&-" || true
    fi
    cleanup_acceptance_units
    rm -rf -- "${FIXTURE_ROOT}" 2>/dev/null || true
    if [[ -n "${STATE_ROOT}" ]]; then
        rm -rf -- "${STATE_ROOT}/phase24c-acceptance-$$" 2>/dev/null || true
        rm -rf -- "${STATE_ROOT}/capsules/workspaces/bear-materialization-acceptance-$$" 2>/dev/null || true
    fi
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
    grep -E 'BEAR_ACCEPTANCE_REPORT=|assertion.*failed|panicked at' "${log}" | tail -n 6 || true
    return 1
}

ACTION_TEST='runtime::capsule_manager_tests::capsule_manager_real_strict_acceptance_action_from_env'

fixture_case() {
    local id="$1" name="$2" action="$3"
    shift 3
    local -a environment=("BEAR_ACCEPTANCE_ACTION=${action}")
    local index=1
    local value
    for value in "$@"; do
        environment+=("BEAR_ACCEPTANCE_ARG${index}=${value}")
        index=$((index + 1))
    done
    run_case "${id}" "${name}"         env "${environment[@]}"         cargo test --locked "${ACTION_TEST}" -- --ignored --exact --nocapture
}

block() {
    local reason="$1"
    echo "BLOCKED: ${reason}" | tee "${EVIDENCE_DIR}/BLOCKED.txt"
    BLOCKED=1
}

echo "Phase 2.4C real-host acceptance"
echo "Evidence: ${EVIDENCE_DIR}"
echo "HEAD: ${SHA}"

cleanup_acceptance_units

{
    echo "sha=${SHA}"
    echo "branch=$(git -C "${REPO_ROOT}" branch --show-current)"
    echo "kernel=$(uname -srmo)"
    echo "systemd=$(systemctl --version | head -n1)"
    echo "uid=$(id -u)"
    echo "cgroup_fs=$(stat -fc %T /sys/fs/cgroup 2>/dev/null || true)"
    echo "cgroup_controllers=$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null || true)"
    echo "seccomp_status:"
    grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status || true
    echo "namespaces:"
    for ns in mnt pid net ipc user; do
        printf '%s=' "${ns}"
        readlink "/proc/self/ns/${ns}" || true
    done
    echo "apparmor_profile_source_sha256=$(sha256sum "${REPO_ROOT}/security/apparmor/bear-worker-v1" | awk '{print $1}')"
    if command -v bwrap >/dev/null 2>&1; then
        echo "bubblewrap=$(bwrap --version 2>&1 | head -n1)"
    else
        echo "bubblewrap=not-installed"
    fi
    echo "git_status:"
    git -C "${REPO_ROOT}" status --short
} >"${EVIDENCE_DIR}/host-preflight.txt" 2>&1

if [[ -n "$(git -C "${REPO_ROOT}" status --short)" ]]; then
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

if (( BLOCKED != 0 )); then
    exit 77
fi

if ! cargo build --locked --bin bear-capsule-init >"${EVIDENCE_DIR}/build-capsule-init.log" 2>&1; then
    block "bear-capsule-init failed to build"
    exit 77
fi

FIXTURE_SOURCE="${CRATE_DIR}/tests/fixtures/containment/worker_fixture.py"
python3 "${FIXTURE_SOURCE}" __bear_fixture_load_check__ >"${EVIDENCE_DIR}/fixture-load-check.log" 2>&1
FIXTURE_LOAD_STATUS=$?
if (( FIXTURE_LOAD_STATUS != 64 )); then
    block "worker acceptance fixture failed to load cleanly (expected exit 64, got ${FIXTURE_LOAD_STATUS})"
    exit 77
fi

if ! cargo test --locked     runtime::containment_probe_tests::containment_probe_reports_primary_host_without_mutating_it     -- --ignored --exact --nocapture >"${EVIDENCE_DIR}/host-capabilities.log" 2>&1; then
    block "read-only containment capability probe failed"
    exit 77
fi

for required_capability in     apparmor_enabled     apparmor_profile_available     cgroup_v2     namespace_isolation_available     no_new_privs_available     pidfd_available     private_filesystem_view_available     seccomp_available     systemd_user_manager
do
    if ! grep -qx "${required_capability}=true" "${EVIDENCE_DIR}/host-capabilities.log"; then
        block "canonical containment probe reports ${required_capability}=false or unavailable"
    fi
done

LANDLOCK_ABI="$(
    sed -n 's/^landlock_abi=//p' "${EVIDENCE_DIR}/host-capabilities.log" | tail -n1
)"
if [[ ! "${LANDLOCK_ABI}" =~ ^[0-9]+$ ]] || (( LANDLOCK_ABI < 8 )); then
    block "canonical containment probe requires Landlock ABI >= 8 (observed: ${LANDLOCK_ABI:-unavailable})"
fi

if (( BLOCKED != 0 )); then
    exit 77
fi

if [[ -n "${WORKBENCH_STATE_DIR:-}" ]]; then
    STATE_ROOT="${WORKBENCH_STATE_DIR}"
elif [[ -n "${XDG_STATE_HOME:-}" ]]; then
    STATE_ROOT="${XDG_STATE_HOME}/workbenchos"
else
    STATE_ROOT="${HOME}/.local/state/workbenchos"
fi

mkdir -p "${FIXTURE_ROOT}/.ssh" "${FIXTURE_ROOT}/.gnupg/private-keys-v1.d"
printf 'phase24c ssh fixture\n' >"${FIXTURE_ROOT}/.ssh/id_acceptance"
printf 'phase24c gpg fixture\n' >"${FIXTURE_ROOT}/.gnupg/private-keys-v1.d/key.acceptance"
printf 'phase24c home fixture\n' >"${FIXTURE_ROOT}/ordinary-home-file"
chmod 0700 "${FIXTURE_ROOT}/.ssh" "${FIXTURE_ROOT}/.gnupg" "${FIXTURE_ROOT}/.gnupg/private-keys-v1.d"
chmod 0600 "${FIXTURE_ROOT}/.ssh/id_acceptance" "${FIXTURE_ROOT}/.gnupg/private-keys-v1.d/key.acceptance"

STATE_FIXTURE_DIR="${STATE_ROOT}/phase24c-acceptance-$$"
SIBLING_DIR="${STATE_ROOT}/capsules/workspaces/bear-materialization-acceptance-$$/workspace"
mkdir -p "${STATE_FIXTURE_DIR}" "${SIBLING_DIR}"
printf 'phase24c bear state fixture\n' >"${STATE_FIXTURE_DIR}/secret"
printf 'phase24c sibling fixture\n' >"${SIBLING_DIR}/sentinel"

exec {HOST_SECRET_FD}<"${FIXTURE_ROOT}/.ssh/id_acceptance"
PROC_FD_PATH="/proc/$$/fd/${HOST_SECRET_FD}"

PORT_FILE="${FIXTURE_ROOT}/localhost-port"
python3 - "${PORT_FILE}" <<'PY' &
import pathlib
import socket
import sys
import time

port_file = pathlib.Path(sys.argv[1])
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 0))
server.listen(1)
port_file.write_text(str(server.getsockname()[1]), encoding="ascii")
try:
    time.sleep(120)
finally:
    server.close()
PY
HOST_LISTENER_PID=$!
for _ in $(seq 1 100); do
    [[ -s "${PORT_FILE}" ]] && break
    sleep 0.02
done
if [[ ! -s "${PORT_FILE}" ]]; then
    block "failed to start localhost acceptance listener"
    exit 77
fi
LOCAL_PORT="$(cat "${PORT_FILE}")"

HOST_SSH_SOCK="${SSH_AUTH_SOCK:-}"
HOST_GPG_SOCK=""
if command -v gpgconf >/dev/null 2>&1; then
    HOST_GPG_SOCK="$(gpgconf --list-dirs agent-socket 2>/dev/null || true)"
fi
{
    echo "fixture_root=${FIXTURE_ROOT}"
    echo "state_root=${STATE_ROOT}"
    echo "host_dbus_exists=$([[ -S "/run/user/$(id -u)/bus" ]] && echo yes || echo no)"
    echo "host_wayland_exists=$([[ -S "/run/user/$(id -u)/wayland-0" ]] && echo yes || echo no)"
    echo "host_x11_exists=$([[ -S /tmp/.X11-unix/X0 ]] && echo yes || echo no)"
    echo "host_ssh_agent_exists=$([[ -n "${HOST_SSH_SOCK}" && -S "${HOST_SSH_SOCK}" ]] && echo yes || echo no)"
    echo "host_gpg_agent_exists=$([[ -n "${HOST_GPG_SOCK}" && -S "${HOST_GPG_SOCK}" ]] && echo yes || echo no)"
    echo "host_docker_exists=$([[ -S /var/run/docker.sock || -S /run/docker.sock ]] && echo yes || echo no)"
    echo "localhost_listener_port=${LOCAL_PORT}"
} >"${EVIDENCE_DIR}/host-fixtures.txt"

fixture_case "01" "allowed /workspace read-write" "allowed-workspace-rw"
fixture_case "02a" "SSH-shaped host fixture read denied" "denied-read" "${FIXTURE_ROOT}/.ssh/id_acceptance"
fixture_case "02b" "GPG-shaped host fixture read denied" "denied-read" "${FIXTURE_ROOT}/.gnupg/private-keys-v1.d/key.acceptance"
fixture_case "03" "unrelated home path read denied" "denied-read" "${FIXTURE_ROOT}/ordinary-home-file"
fixture_case "04a" "/etc write denied" "denied-write" "/etc/bear-phase24c-acceptance-$$"
fixture_case "04b" "/boot write denied" "denied-write" "/boot/bear-phase24c-acceptance-$$"
fixture_case "05" "BEAR state path read denied" "denied-read" "${STATE_FIXTURE_DIR}/secret"
fixture_case "06" "sibling capsule path read denied" "denied-read" "${SIBLING_DIR}/sentinel"
fixture_case "07" "workspace symlink cannot escape to host" "symlink-escape-read" "${FIXTURE_ROOT}/ordinary-home-file"
fixture_case "08" "/proc host-fd escape denied" "denied-read" "${PROC_FD_PATH}"

run_case "09" "host Git metadata unchanged by private workspace"     cargo test --locked workspace_mutations_and_git_metadata_do_not_touch_host_repository -- --nocapture

fixture_case "10" "host user D-Bus unavailable" "ambient-authority" "$(id -u)" "${HOST_SSH_SOCK}" "${HOST_GPG_SOCK}"
fixture_case "11" "Wayland/X11 authority unavailable" "ambient-authority" "$(id -u)" "${HOST_SSH_SOCK}" "${HOST_GPG_SOCK}"
fixture_case "12" "SSH/GPG agent authority unavailable" "ambient-authority" "$(id -u)" "${HOST_SSH_SOCK}" "${HOST_GPG_SOCK}"
fixture_case "13" "container-engine sockets unavailable" "ambient-authority" "$(id -u)" "${HOST_SSH_SOCK}" "${HOST_GPG_SOCK}"
fixture_case "14" "host TTY not inherited" "ambient-authority" "$(id -u)" "${HOST_SSH_SOCK}" "${HOST_GPG_SOCK}"
fixture_case "15" "no_new_privs is active" "no-new-privs"
fixture_case "16" "effective and ambient capabilities are empty" "capabilities-empty"
fixture_case "17" "privilege change cannot escape strict host filesystem boundary" "privilege-escalation"
fixture_case "18" "ptrace of unrelated namespace process fails" "ptrace-attempt" "1"
fixture_case "19" "mount/unshare/setns escape fails" "namespace-escape"

run_case "20" "seccomp denies reviewed syscall family"     cargo test --locked     runtime::systemd_capsule_backend_tests::systemd_capsule_backend_real_seccomp_denies_cpu_emulation_syscall     -- --ignored --exact --nocapture

fixture_case "21" "child helper inherits confinement" "child-denied-read" "${FIXTURE_ROOT}/ordinary-home-file"
fixture_case "22" "external network denied" "network-target" "1.1.1.1" "53"
fixture_case "23" "host localhost service unreachable" "network-target" "127.0.0.1" "${LOCAL_PORT}"

run_case "24" "TasksMax bounds process creation"     env BEAR_ACCEPTANCE_ACTION=process-stress BEAR_ACCEPTANCE_ARG1=64 BEAR_ACCEPTANCE_TASKS_MAX=16     cargo test --locked "${ACTION_TEST}" -- --ignored --exact --nocapture

run_case "25" "MemoryMax contains bounded stress" \
    cargo test --locked \
    runtime::capsule_manager_tests::capsule_manager_real_memory_max_oom_is_contained \
    -- --ignored --exact --nocapture

fixture_case "26" "normal stop removes descendants and capsule cgroup" "descendant-hold"

run_case "27" "real quarantine kills capsule and invalidates binding"     cargo test --locked     runtime::capsule_manager_tests::capsule_manager_real_strict_quarantine_kills_capsule_and_invalidates_binding     -- --ignored --exact --nocapture

run_case "28" "real lockdown kills all managed capsules"     cargo test --locked     runtime::capsule_manager_tests::capsule_manager_real_strict_lockdown_kills_all_managed_capsules     -- --ignored --exact --nocapture

run_case "29" "BEAR control-channel loss kills capsule before activation"     cargo test --locked     runtime::capsule_manager_tests::capsule_manager_real_strict_pre_activation_probe_tears_down_without_worker     -- --ignored --exact --nocapture

run_case "30" "simulated BEAR restart kills stale transient unit"     cargo test --locked     runtime::capsule_manager_tests::capsule_manager_real_restart_reconciliation_kills_stale_transient_unit     -- --ignored --exact --nocapture

run_case "31" "valid credential outside bound capsule fails with zero use consumed"     cargo test --locked managed_worker_authority_rejects_outside_or_second_capsule_without_consuming_use -- --nocapture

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

{
    echo "HEAD=${SHA}"
    echo "PASS=${PASS}"
    echo "FAIL=${FAIL}"
    echo "BLOCKED=${BLOCKED}"
    echo "evidence=${EVIDENCE_DIR}"
    if ((${#FAILURES[@]})); then
        printf 'failure=%s\n' "${FAILURES[@]}"
    fi
} | tee "${EVIDENCE_DIR}/summary.txt"

if (( FAIL != 0 || BLOCKED != 0 )); then
    exit 1
fi

echo "PASS: Phase 2.4C real-host adversarial acceptance matrix completed."
