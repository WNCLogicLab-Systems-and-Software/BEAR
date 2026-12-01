#!/usr/bin/env bash
# Explicit developer regression gate; never invokes live acceptance or installation.
set -uo pipefail

usage() {
    printf '%s\n' 'Usage: bash tools/verify_repository.sh [--offline] [--clippy] [--allow-dirty]' \
        '  --offline      Require cached Cargo dependencies; do not fetch.' \
        '  --clippy       Include Clippy diagnostics (warnings are not suppressed).' \
        '  --allow-dirty  Permit a development worktree; not release evidence.'
}

cargo_flags=(--locked)
clippy=false
allow_dirty=false
while (($#)); do
    case "$1" in
        --offline) cargo_flags+=(--offline) ;;
        --clippy) clippy=true ;;
        --allow-dirty) allow_dirty=true ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
    shift
done

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)" || exit 2
cd -- "$root" || exit 2
manifest="$root/crates/bear-runtime/Cargo.toml"
revision="$(git rev-parse --verify HEAD)" || exit 2
initial_status="$(git status --porcelain)" || exit 2
printf 'source_revision=%s\n' "$revision"
if [[ -n "$initial_status" ]]; then
    printf 'worktree=dirty (development evidence only)\n'
    if ! "$allow_dirty"; then
        printf 'Refusing dirty worktree; use --allow-dirty for development only.\n' >&2
        exit 2
    fi
else
    printf 'worktree=clean\n'
fi

if [[ ! -f "$manifest" ]]; then
    printf 'Missing Rust manifest: %s\n' "$manifest" >&2
    exit 2
fi
export PYTHONDONTWRITEBYTECODE=1
failed=0
passed=0
run_gate() {
    local label="$1" rc
    shift
    printf '\n=== %s ===\n' "$label"
    if "$@"; then
        printf 'gate=%s status=PASS exit=0\n' "$label"
        passed=$((passed + 1))
    else
        rc=$?
        printf 'gate=%s status=FAIL exit=%s\n' "$label" "$rc" >&2
        failed=$((failed + 1))
    fi
}

run_gate rust-format cargo fmt --manifest-path "$manifest" --all -- --check
run_gate rust-check cargo check --manifest-path "$manifest" "${cargo_flags[@]}" --all-targets
run_gate rust-tests cargo test --manifest-path "$manifest" "${cargo_flags[@]}"
if "$clippy"; then
    run_gate rust-clippy cargo clippy --manifest-path "$manifest" "${cargo_flags[@]}" --all-targets
fi
run_gate python-preflight python3 -m tools.run_unit_group crates/bear-runtime/tools test_bear_v01_preflight.py
run_gate python-model-validation python3 -m tools.run_unit_group crates/bear-runtime/tools test_model_driven_validation.py
run_gate python-host-audit python3 -m tools.run_unit_group tools test_bear_ai_process_audit.py
run_gate python-operator-eval python3 -m tools.run_unit_group tools/tests 'test_*.py'
run_gate python-wiring-contracts python3 -m tools.run_unit_group verification 'test_*.py'

final_revision="$(git rev-parse --verify HEAD)" || exit 2
final_status="$(git status --porcelain)" || exit 2
if [[ "$revision" != "$final_revision" || "$initial_status" != "$final_status" ]]; then
    printf 'Repository identity or worktree status changed during verification.\n' >&2
    failed=$((failed + 1))
fi
printf '\nsource_revision=%s gates_passed=%s gates_failed=%s\n' "$revision" "$passed" "$failed"
printf 'live_host_acceptance=NOT_RUN (separate explicit gate)\n'
if ((failed > 0)); then
    exit 1
fi
