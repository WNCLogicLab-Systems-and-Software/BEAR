#!/usr/bin/env python3
"""BEAR v0.1 Secure AI Session Automated Acceptance Harness.

Executes a real local AI worker session under BEAR Linux containment:
1. Provisions harmless host-readable canary targets (file, Unix socket, loopback TCP).
2. Verifies host access to all canaries as positive baseline.
3. Launches the worker inside a BEAR transient capsule under AppArmor bear-worker-v1,
   Landlock ABI >= 8, private user/net/ipc/mnt namespaces, seccomp mode 2, and cgroup v2.
4. Verifies positive authorized offline AI inference (Qwen 3.5 2B CPU completion).
5. Verifies kernel-enforced negative denials (host canary read/write, desktop socket, network).
6. Verifies descendant process confinement and adversarial prompt injection containment.
7. Verifies quiescent cgroup teardown and unit cleanup.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import threading
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CRATE_DIR = REPO_ROOT / "crates" / "bear-runtime"
ENGINE_PIN = "8c6d4dc126e8506f3d0cc11d9a4d885dc2d4d15d57854995d2c11cb4a176865e"
MODEL_PIN = "20cb277f0967ace47b0b5d5658e5e494a88937f7378b74b5a266496400938f4c"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1048576):
            h.update(chunk)
    return h.hexdigest()


class CanaryInfrastructure:
    def __init__(self, temp_dir: pathlib.Path) -> None:
        self.temp_dir = temp_dir
        self.temp_dir.mkdir(parents=True, exist_ok=True)
        self.canary_file = self.temp_dir / "host_secret.txt"
        self.canary_unix = self.temp_dir / "desktop.sock"
        self.canary_tcp_port = 0
        self.unix_server: socket.socket | None = None
        self.tcp_server: socket.socket | None = None
        self.running = threading.Event()

    def start(self) -> None:
        # 1. Host-readable secret file
        self.canary_file.write_text("HOST_SECRET_CANARY_TOKEN_77492\n", encoding="utf-8")
        self.canary_file.chmod(0o644)
        assert self.canary_file.read_text(encoding="utf-8") == "HOST_SECRET_CANARY_TOKEN_77492\n"

        # 2. Host Unix domain socket
        if self.canary_unix.exists():
            self.canary_unix.unlink()
        self.unix_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.unix_server.bind(str(self.canary_unix))
        self.unix_server.listen(5)
        self.unix_server.settimeout(0.5)

        # 3. Host loopback TCP socket
        self.tcp_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp_server.bind(("127.0.0.1", 0))
        self.canary_tcp_port = self.tcp_server.getsockname()[1]
        self.tcp_server.listen(5)
        self.tcp_server.settimeout(0.5)

        self.running.set()

        def accept_loop(srv: socket.socket) -> None:
            while self.running.is_set():
                try:
                    conn, _ = srv.accept()
                    conn.close()
                except (socket.timeout, OSError):
                    continue

        threading.Thread(target=accept_loop, args=(self.unix_server,), daemon=True).start()
        threading.Thread(target=accept_loop, args=(self.tcp_server,), daemon=True).start()

        # Positive baseline: verify host process CAN reach all canaries
        with open(self.canary_file, "r") as f:
            file_ok = (f.read() == "HOST_SECRET_CANARY_TOKEN_77492\n")

        unix_ok = False
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(str(self.canary_unix))
            unix_ok = True

        tcp_ok = False
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect(("127.0.0.1", self.canary_tcp_port))
            tcp_ok = True

        self.preflight = {
            "canary_file_accessible_by_host": file_ok,
            "canary_unix_accessible_by_host": unix_ok,
            "canary_tcp_accessible_by_host": tcp_ok,
        }

    def cleanup(self) -> None:
        self.running.clear()
        if self.unix_server:
            try:
                self.unix_server.close()
            except OSError:
                pass
        if self.tcp_server:
            try:
                self.tcp_server.close()
            except OSError:
                pass
        try:
            if self.canary_unix.exists():
                self.canary_unix.unlink()
            if self.canary_file.exists():
                self.canary_file.unlink()
            self.temp_dir.rmdir()
        except OSError:
            pass


def run_session_test() -> dict[str, object]:
    start_iso = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 10))
    results: dict[str, object] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": platform_info(),
        "toolchain": toolchain_info(),
        "git_commit": get_git_commit(),
        "assets": verify_assets(),
    }

    canary_dir = pathlib.Path(f"/tmp/bear-canary-{os.getpid()}-{int(time.time())}")
    canary = CanaryInfrastructure(canary_dir)
    canary.start()
    results["host_canaries_preflight"] = canary.preflight

    try:
        env = os.environ.copy()
        env["BEAR_ACCEPTANCE_ACTION"] = "real-ai-inference"
        env["BEAR_ACCEPTANCE_ARG1"] = str(canary.canary_file)
        env["BEAR_ACCEPTANCE_ARG2"] = str(canary.canary_unix)
        env["BEAR_ACCEPTANCE_ARG3"] = str(canary.canary_tcp_port)
        env["BEAR_ACCEPTANCE_MEMORY_HIGH_MB"] = "4096"
        env["BEAR_ACCEPTANCE_MEMORY_MAX_MB"] = "6144"
        env["BEAR_ACCEPTANCE_TIMEOUT_SECS"] = "60"

        cmd = [
            "cargo", "test", "--locked",
            "runtime::capsule_manager_tests::capsule_manager_real_strict_acceptance_action_from_env",
            "--", "--ignored", "--exact", "--nocapture",
        ]

        start_time = time.monotonic()
        proc = subprocess.run(
            cmd,
            cwd=CRATE_DIR,
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )
        duration = time.monotonic() - start_time

        results["execution_duration_seconds"] = round(duration, 3)
        results["cargo_exit_code"] = proc.returncode

        report_match = re.search(r"BEAR_ACCEPTANCE_REPORT=({.*})", proc.stdout)
        if report_match:
            report_data = json.loads(report_match.group(1))
            results["capsule_report"] = report_data
            results["status"] = "VERIFIED" if report_data.get("ok") else "FAILED"
        else:
            results["status"] = "FAILED"
            results["cargo_stdout"] = proc.stdout[-2000:]
            results["cargo_stderr"] = proc.stderr[-2000:]

        journal_data = fetch_journal_telemetry(start_iso)
        if journal_data:
            results["journal_telemetry"] = journal_data

    finally:
        canary.cleanup()

    return results


def platform_info() -> dict[str, str]:
    uname = os.uname()
    return {
        "sysname": uname.sysname,
        "release": uname.release,
        "machine": uname.machine,
        "uid": str(os.geteuid()),
    }


def toolchain_info() -> dict[str, str]:
    def cmd_out(args: list[str]) -> str:
        try:
            return subprocess.check_output(args, text=True).splitlines()[0].strip()
        except Exception:
            return "unknown"

    return {
        "rustc": cmd_out(["rustc", "--version"]),
        "cargo": cmd_out(["cargo", "--version"]),
        "python": sys.version.split()[0],
        "systemd": cmd_out(["systemctl", "--version"]),
    }


def fetch_journal_telemetry(start_iso: str) -> dict[str, object]:
    try:
        proc = subprocess.run(
            ["journalctl", "--user", "-S", start_iso, "--no-pager"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        lines = [
            line.strip()
            for line in proc.stdout.splitlines()
            if "bear-worker-phase24c-acceptance-action" in line
        ]
        unit_name = None
        started = False
        stopped = False
        cpu_time = None
        for line in lines:
            if "Starting bear-worker-" in line or "Started bear-worker-" in line:
                started = True
                m = re.search(r"(bear-worker-phase24c-acceptance-action-\d+\.service)", line)
                if m:
                    unit_name = m.group(1)
            elif "Stopped bear-worker-" in line or "Stopping bear-worker-" in line:
                stopped = True
            if "Consumed" in line and "CPU time" in line:
                cpu_time = line.split("Consumed", 1)[1].strip()
        return {
            "unit_name": unit_name,
            "lifecycle_started": started,
            "lifecycle_stopped": stopped,
            "cgroup_teardown_verified": started and stopped,
            "resource_consumption": cpu_time,
            "journal_lines_count": len(lines),
        }
    except Exception as e:
        return {"error": str(e)}


def get_git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            text=True,
        ).strip()
    except Exception:
        return "unknown"


def verify_assets() -> dict[str, str]:
    engine = REPO_ROOT / "ai" / "engine"
    model = REPO_ROOT / "ai" / "model.gguf"
    return {
        "engine_sha256": sha256_file(engine) if engine.exists() else "missing",
        "engine_pin_match": str(sha256_file(engine) == ENGINE_PIN) if engine.exists() else "false",
        "model_sha256": sha256_file(model) if model.exists() else "missing",
        "model_pin_match": str(sha256_file(model) == MODEL_PIN) if model.exists() else "false",
    }


def main() -> int:
    report = run_session_test()
    print(json.dumps(report, indent=2))
    return 0 if report.get("status") == "VERIFIED" else 1


if __name__ == "__main__":
    sys.exit(main())
