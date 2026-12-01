#!/usr/bin/env python3
"""Read-only BEAR v0.1 host prerequisite inventory; NOT containment acceptance.

No installation, service start/stop, policy modification, privilege elevation,
network access, or agent execution is performed. Exit 77 means blocked, 0 means
only that the listed prerequisites were observed. Never use exit 0 to claim a
security release is accepted.
"""
from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

SCHEMA = "bear.secure-session.preflight.v1"
PROFILE = "bear-worker-v1"
REQUIRED_CHECK_IDS = (
    "linux_kernel", "source_revision", "source_worktree_clean",
    "systemd_installed", "user_systemd_manager", "cgroup_v2",
    "apparmor_lsm", "apparmor_installed_source_match",
    "apparmor_profile_enforced", "strict_workspace_mountpoint",
)
REPO = Path(__file__).resolve().parents[3]


def run_read_only(argv: list[str]) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            argv, check=False, capture_output=True, text=True, timeout=5
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, "unavailable"
    if proc.returncode != 0:
        return False, "unavailable"
    return True, proc.stdout.strip()


def read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def decision(checks: list[dict[str, str]]) -> str:
    """Unknown mandatory prerequisites block, rather than silently weakening rules."""
    ids = [c.get("id") for c in checks]
    if (len(ids) != len(REQUIRED_CHECK_IDS)
            or set(ids) != set(REQUIRED_CHECK_IDS)
            or any(c.get("state") != "PASS" for c in checks)):
        return "BLOCKED"
    return "PREREQUISITES_OBSERVED_NOT_SECURITY_ACCEPTED"


def inspect(repo: Path = REPO) -> dict[str, object]:
    checks: list[dict[str, str]] = []

    def add(name: str, ok: bool, observed: str) -> None:
        checks.append({"id": name, "state": "PASS" if ok else "BLOCKED", "observed": observed})

    add("linux_kernel", platform.system() == "Linux", platform.system())

    ok, revision = run_read_only(["git", "-C", str(repo), "rev-parse", "HEAD"])
    add("source_revision", ok and len(revision) == 40, revision if ok else "unavailable")
    ok, dirty = run_read_only(["git", "-C", str(repo), "status", "--porcelain"])
    add("source_worktree_clean", ok and not dirty, "clean" if ok and not dirty else "dirty_or_unavailable")

    ok, version = run_read_only(["systemctl", "--version"])
    add("systemd_installed", ok and version.startswith("systemd "), version.split("\n")[0] if ok else "unavailable")
    ok, _ = run_read_only(["systemctl", "--user", "show-environment"])
    add("user_systemd_manager", ok, "responded" if ok else "unavailable")

    ok, fs_type = run_read_only(["stat", "-fc", "%T", "/sys/fs/cgroup"])
    controllers = read_text(Path("/sys/fs/cgroup/cgroup.controllers"))
    add("cgroup_v2", ok and fs_type == "cgroup2fs" and controllers is not None,
        fs_type if ok else "unavailable")

    lsm = read_text(Path("/sys/kernel/security/lsm"))
    add("apparmor_lsm", lsm is not None and "apparmor" in lsm.strip().split(","),
        "present" if lsm is not None and "apparmor" in lsm.strip().split(",") else "unavailable_or_disabled")

    source = repo / "security" / "apparmor" / PROFILE
    installed = Path("/etc/apparmor.d") / PROFILE
    source_hash, installed_hash = sha256(source), sha256(installed)
    same = source_hash is not None and source_hash == installed_hash
    add("apparmor_installed_source_match", same, "identical" if same else "missing_or_mismatched")

    loaded = read_text(Path("/sys/kernel/security/apparmor/profiles"))
    enforced = loaded is not None and any(
        line == f"{PROFILE} (enforce)" for line in loaded.splitlines()
    )
    add("apparmor_profile_enforced", enforced, "enforce" if enforced else "unavailable_or_not_enforced")

    add("strict_workspace_mountpoint", Path("/workspace").is_dir(),
        "present" if Path("/workspace").is_dir() else "missing")

    return {
        "schema": SCHEMA,
        "result": decision(checks),
        "scope": "read_only_host_preflight_only",
        "checks": checks,
        "not_verified": [
            "Landlock ABI and applied worker rules",
            "seccomp and process/cgroup binding during live execution",
            "complete effective systemd unit and runtime confinement",
            "agent behavior, credential isolation, network egress, teardown",
            "release packaging, security audit, or production admission",
        ],
    }


def main() -> int:
    try:
        report = inspect()
    except Exception as error:
        # Do not claim a passed preflight on unexpected probe failures.
        print(json.dumps({"schema": SCHEMA, "result": "BLOCKED", "error": type(error).__name__}))
        return 77
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["result"] == "PREREQUISITES_OBSERVED_NOT_SECURITY_ACCEPTED" else 77


if __name__ == "__main__":
    sys.exit(main())
