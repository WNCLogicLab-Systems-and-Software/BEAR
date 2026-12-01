#!/usr/bin/env python3
"""Standalone lifecycle, recovery, packaging, and baseline resource qualification for BEAR.

Tests the packaged `bear-v<version>.tar.gz` distribution using actual executable
processes in isolated disposable directories without modifying `~/.local/state/workbenchos`,
live StateMemory, or host security configuration.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


REQUIRED_PACKAGE_ENTRIES = (
    "bin/bear",
    "tools/recover_safe_mode.py",
    "docs/release/SAFE_MODE_RECOVERY.md",
    "bin/bear-core",
    "bin/intelligence-core",
    "bin/bear-capsule-init",
    "security/apparmor/bear-worker-v1",
    "systemd/bear.service",
    "systemd/bear.socket",
    "docs/release/QUICKSTART.md",
    "docs/release/REMOVAL.md",
    "docs/release/BEAR_STANDALONE_DEVELOPER_PREVIEW.md",
    "docs/release/BEAR_DP1_BASELINE.md",
    "docs/release/SUPPORTED_HOSTS.md",
    "docs/architecture/BEAR_TRUST_BOUNDARY.md",
    "THIRD_PARTY_NOTICES.md",
    "LICENSE",
    "NOTICE",
    "LICENSE_STATUS.md",
    "docs/legal/COMMERCIAL_LICENSING.md",
    "LIMITATIONS.md",
    "README.md",
    "PROVENANCE.json",
    "SHA256SUMS.txt",
)

CONFLICTING_ENV_KEYS = (
    "BEAR_STATE_DIR",
    "WORKBENCH_STATE_DIR",
    "BEAR_SOCKET_DIR",
    "WORKBENCH_SOCKET_DIR",
    "BEAR_AI_PROVIDER",
    "WORKBENCH_AI_PROVIDER",
    "BEAR_OLLAMA_BASE_URL",
    "WORKBENCH_OLLAMA_BASE_URL",
    "OLLAMA_BASE_URL",
    "BEAR_OLLAMA_MODEL",
    "WORKBENCH_OLLAMA_MODEL",
    "OLLAMA_MODEL",
    "BEAR_OLLAMA_TIMEOUT_SECONDS",
    "WORKBENCH_OLLAMA_TIMEOUT_SECONDS",
    "OLLAMA_TIMEOUT_SECONDS",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def parse_sha256sums(manifest_path: Path) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for raw_line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        digest, rel = line.split(None, 1)
        entries.append((digest, rel.lstrip("*")))
    return entries


def verify_extracted_package_tree(extracted_root: Path, expected_revision: str | None = None) -> dict[str, Any]:
    for rel in REQUIRED_PACKAGE_ENTRIES:
        target = extracted_root / rel
        if not target.exists():
            raise AssertionError(f"Package missing required entry: {rel}")

    manifest_path = extracted_root / "SHA256SUMS.txt"
    checked = 0
    for expected_hash, rel in parse_sha256sums(manifest_path):
        file_path = extracted_root / rel
        if not file_path.is_file():
            raise AssertionError(f"Manifest entry missing on disk: {rel}")
        actual_hash = sha256_file(file_path)
        if actual_hash != expected_hash:
            raise AssertionError(f"Checksum mismatch for {rel}: {actual_hash} != {expected_hash}")
        checked += 1

    provenance = json.loads((extracted_root / "PROVENANCE.json").read_text(encoding="utf-8"))
    version = provenance["version"]
    release_notes = extracted_root / "docs" / "release" / f"RELEASE_NOTES_v{version}.md"
    if not release_notes.is_file():
        raise AssertionError(f"Package missing release notes: {release_notes.name}")
    if expected_revision and provenance.get("git_commit") != expected_revision:
        raise AssertionError(
            f"PROVENANCE.json commit {provenance.get('git_commit')} != {expected_revision}"
        )
    return {
        "version": version,
        "provenance": provenance,
        "manifest_files_verified": checked,
    }


def make_isolated_env(
    base_dir: Path,
    *,
    ai_provider: str = "none",
    ollama_url: str | None = None,
    use_default_xdg: bool = False,
) -> dict[str, str]:
    home_dir = base_dir / "home"
    xdg_state = home_dir / ".local" / "state"
    xdg_runtime = base_dir / "xdg-runtime"
    sm_state = base_dir / "sm-state"
    sm_runtime = base_dir / "sm-runtime"
    for d in (home_dir, xdg_state, xdg_runtime, sm_state, sm_runtime):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)

    env = os.environ.copy()
    for k in CONFLICTING_ENV_KEYS:
        env.pop(k, None)
    env["HOME"] = str(home_dir)
    env["XDG_STATE_HOME"] = str(xdg_state)
    env["XDG_RUNTIME_DIR"] = str(xdg_runtime)
    env["STATEMEMORY_STATE_DIR"] = str(sm_state)
    env["STATEMEMORY_RUNTIME_DIR"] = str(sm_runtime)
    env["BEAR_AI_PROVIDER"] = ai_provider
    if ollama_url:
        env["BEAR_OLLAMA_BASE_URL"] = ollama_url

    if not use_default_xdg:
        bear_state = base_dir / "bear-state"
        bear_state.mkdir(parents=True, exist_ok=True)
        os.chmod(bear_state, 0o700)
        env["BEAR_STATE_DIR"] = str(bear_state)
        env["BEAR_SOCKET_DIR"] = "bear"

    return env


def run_interactive_bytes(
    binary: Path, stdin_bytes: bytes, env: dict[str, str], cwd: Path
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(binary)],
        input=stdin_bytes,
        capture_output=True,
        cwd=str(cwd),
        env=env,
        timeout=30,
        check=False,
    )


def run_interactive(
    binary: Path, lines: list[str], env: dict[str, str], cwd: Path
) -> subprocess.CompletedProcess[bytes]:
    stdin_bytes = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    return run_interactive_bytes(binary, stdin_bytes, env, cwd)


def parse_recovery_status(stdout_text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in stdout_text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            parsed[k.strip()] = v.strip()
    return parsed


def read_recovery_status(binary: Path, env: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    proc = subprocess.run(
        [str(binary), "--recovery-status"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"--recovery-status failed rc={proc.returncode}: {proc.stderr!r}")
    return proc, parse_recovery_status(proc.stdout)


def assert_recovery_clean(binary: Path, env: dict[str, str]) -> dict[str, str]:
    proc, parsed = read_recovery_status(binary, env)
    expected = {
        "state": "present",
        "clean_shutdown": "true",
        "consecutive_crashes": "0",
        "recovery_mode": "NORMAL",
        "configured_safe_mode": "false",
    }
    for k, want in expected.items():
        if parsed.get(k) != want:
            raise AssertionError(
                f"Expected recovery field {k}={want!r}, got {parsed.get(k)!r} in:\n{proc.stdout}"
            )
    return parsed


def start_surface_service(
    binary: Path,
    env: dict[str, str],
    cwd: Path,
    sock_path: Path,
    *,
    pass_fds: tuple[int, ...] = (),
    preexec_fn: Any = None,
) -> tuple[subprocess.Popen[bytes], list[bytes]]:
    proc = subprocess.Popen(
        [str(binary), "--service"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(cwd),
        env=env,
        pass_fds=pass_fds,
        preexec_fn=preexec_fn,
    )
    chunks = wait_for_service(proc, sock_path)
    return proc, chunks


def wait_for_service(proc: subprocess.Popen[bytes], sock_path: Path) -> list[bytes]:
    chunks: list[bytes] = []

    def drain() -> None:
        assert proc.stderr is not None
        while True:
            line = proc.stderr.readline()
            if not line:
                break
            chunks.append(line)

    t = threading.Thread(target=drain, daemon=True)
    t.start()
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"--service exited early ({proc.returncode}): {b''.join(chunks)!r}")
        if b"event=service.ready" in b"".join(chunks) and sock_path.exists():
            return chunks
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for --service socket {sock_path}: {b''.join(chunks)!r}")


def stop_surface_service(
    proc: subprocess.Popen[bytes], stderr_chunks: list[bytes], sig: int = signal.SIGTERM
) -> tuple[int, str, str]:
    if proc.poll() is None:
        proc.send_signal(sig)
    try:
        rc = proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait(timeout=5)
        raise AssertionError(f"--service did not exit cleanly on signal {sig}; had to SIGKILL (rc={rc})")
    stdout_text = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
    if proc.stderr:
        rem = proc.stderr.read()
        if rem:
            stderr_chunks.append(rem)
    stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
    return rc, stdout_text, stderr_text


def send_surface_chat(sock_path: Path, request_id: str, query: str) -> dict[str, Any]:
    req = (
        json.dumps(
            {
                "contract": "bear.surface.request.v1",
                "request_id": request_id,
                "type": "chat.submit",
                "query": query,
            }
        ).encode("utf-8")
        + b"\n"
    )
    buf = bytearray()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        s.connect(str(sock_path))
        s.sendall(req)
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
    resp = json.loads(buf.decode("utf-8"))
    if resp.get("status") != "ok" or resp.get("request_id") != request_id:
        raise AssertionError(f"Unexpected Surface response for {request_id}: {resp!r}")
    return resp


def read_proc_rss_kib(pid: int) -> int:
    status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return -1


def read_proc_cpu_ticks(pid: int) -> int:
    stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    after_comm = stat.rsplit(")", 1)[1].split()
    utime = int(after_comm[11])
    stime = int(after_comm[12])
    return utime + stime


def snapshot_legacy_workbench_state() -> dict[str, str] | None:
    legacy_dir = Path.home() / ".local" / "state" / "workbenchos"
    if not legacy_dir.exists():
        return None
    snap: dict[str, str] = {}
    for name in ("workspace_context.json", "runtime_state.json", "configuration.json"):
        p = legacy_dir / name
        if p.is_file():
            snap[name] = sha256_file(p)
    return snap


def find_unused_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main() -> int:
    parser = argparse.ArgumentParser(description="Qualify BEAR standalone package lifecycle and recovery.")
    parser.add_argument("--tarball", required=True, help="Path to dist/bear-v<version>.tar.gz")
    parser.add_argument("--output-dir", required=True, help="Directory for qualification artifacts")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    tarball = Path(args.tarball)
    if not tarball.is_absolute():
        tarball = repo_root / tarball
    if not tarball.is_file():
        print(f"ERROR: Tarball not found: {tarball}", file=sys.stderr)
        return 2

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    git_head = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", "HEAD"], text=True
    ).strip()
    legacy_before = snapshot_legacy_workbench_state()

    report: dict[str, Any] = {
        "tarball": str(tarball),
        "tarball_sha256": sha256_file(tarball),
        "tarball_bytes": tarball.stat().st_size,
        "git_head": git_head,
        "checks": {},
    }

    with tempfile.TemporaryDirectory(prefix="bear-standalone-lifecycle-") as tmp:
        tmp_path = Path(tmp)
        extract_base = tmp_path / "extracted"
        extract_base.mkdir()
        with tarfile.open(tarball, "r:gz") as tf:
            tf.extractall(extract_base, filter="tar")

        roots = [p for p in extract_base.iterdir() if p.is_dir()]
        if len(roots) != 1:
            raise AssertionError(f"Expected 1 top-level directory in tarball, got {roots}")
        pkg_root = roots[0]

        # 1. Package contents, checksums, and embedded version/revision
        pkg_info = verify_extracted_package_tree(pkg_root, expected_revision=git_head)
        bear_bin = pkg_root / "bin" / "bear"
        init_bin = pkg_root / "bin" / "bear-capsule-init"
        ver_proc = subprocess.run([str(bear_bin), "--version"], capture_output=True, text=True, check=False)
        if ver_proc.returncode != 0 or pkg_info["version"] not in ver_proc.stdout or git_head not in ver_proc.stdout:
            raise AssertionError(f"--version check failed: rc={ver_proc.returncode}, out={ver_proc.stdout!r}")
        report["checks"]["package_and_version"] = {
            "status": "PASS",
            "version_output": ver_proc.stdout.strip(),
            "manifest_files_verified": pkg_info["manifest_files_verified"],
        }

        # 2. First-run initialization without AI provider and without StateMemory (normal exit)
        run1_dir = tmp_path / "run_primary"
        env1 = make_isolated_env(run1_dir, ai_provider="none")
        t0 = time.monotonic()
        p1 = run_interactive(bear_bin, ["project.show", "statememory status", "models.list", "help", "exit"], env1, run1_dir)
        cold_ms = round((time.monotonic() - t0) * 1000.0, 2)
        out1 = p1.stdout.decode("utf-8", errors="replace")
        (output_dir / "first_run_stdout.txt").write_text(out1, encoding="utf-8")
        if p1.returncode != 0:
            raise AssertionError(f"First-run interactive exited {p1.returncode}: {p1.stderr!r}")
        for expected in (
            "Welcome to B.E.A.R.",
            pkg_info["version"],
            f"source_revision={git_head}",
            "DISABLED / UNREGISTERED",
            "DEVELOPMENT PROJECT AWARENESS",
            "STATEMEMORY STATUS",
            "Unavailable",
            "NO PROVIDER CONFIGURED",
            "PermissionDenied - Gated in DP1",
            "BEAR shutting down.",
        ):
            if expected not in out1:
                raise AssertionError(f"First-run output missing {expected!r}")
        assert_recovery_clean(bear_bin, env1)
        report["checks"]["first_run_and_no_ai_no_statememory"] = {
            "status": "PASS",
            "exit_code": p1.returncode,
            "cold_session_ms": cold_ms,
        }

        # 3. Interactive stdin EOF shutdown (no explicit `exit` command)
        eof_dir = tmp_path / "run_eof"
        env_eof = make_isolated_env(eof_dir, ai_provider="none")
        p_eof = run_interactive_bytes(bear_bin, b"models.list\n", env_eof, eof_dir)
        out_eof = p_eof.stdout.decode("utf-8", errors="replace")
        if p_eof.returncode != 0 or "BEAR shutting down." not in out_eof:
            raise AssertionError(f"Interactive EOF failed: rc={p_eof.returncode}, out={out_eof!r}")
        assert_recovery_clean(bear_bin, env_eof)
        report["checks"]["interactive_stdin_eof"] = {"status": "PASS", "exit_code": p_eof.returncode}

        # 4. Restart & persistent state integrity (welcome banner does NOT repeat)
        t1 = time.monotonic()
        p2 = run_interactive(bear_bin, ["project.set standalone-alpha", "exit"], env1, run1_dir)
        warm_ms = round((time.monotonic() - t1) * 1000.0, 2)
        out2 = p2.stdout.decode("utf-8", errors="replace")
        if p2.returncode != 0 or "Welcome to B.E.A.R." in out2 or "Active project: standalone-alpha" not in out2:
            raise AssertionError(f"Restart state mutation failed: rc={p2.returncode}, out={out2!r}")
        assert_recovery_clean(bear_bin, env1)

        p3 = run_interactive(bear_bin, ["project.show", "state.status", "exit"], env1, run1_dir)
        out3 = p3.stdout.decode("utf-8", errors="replace")
        if p3.returncode != 0 or "Active project: standalone-alpha" not in out3 or "Recovery Mode:      NORMAL" not in out3:
            raise AssertionError(f"Restart persistence check failed: rc={p3.returncode}, out={out3!r}")
        assert_recovery_clean(bear_bin, env1)
        report["checks"]["restart_and_persistence"] = {
            "status": "PASS",
            "warm_session_ms": warm_ms,
        }

        # 5. Standalone coexistence default namespace (never silently selects legacy `workbenchos`)
        coexist_dir = tmp_path / "run_coexist"
        env_coexist = make_isolated_env(coexist_dir, ai_provider="none", use_default_xdg=True)
        legacy_sibling = Path(env_coexist["XDG_STATE_HOME"]) / "workbenchos"
        legacy_sibling.mkdir(parents=True, exist_ok=True)
        sentinel_file = legacy_sibling / "sentinel.json"
        sentinel_file.write_text('{"legacy":"do-not-touch"}\n', encoding="utf-8")
        sentinel_hash = sha256_file(sentinel_file)

        p_co = run_interactive(bear_bin, ["project.set standalone-coexist", "exit"], env_coexist, coexist_dir)
        if p_co.returncode != 0:
            raise AssertionError(f"Coexistence interactive failed: {p_co.stderr!r}")
        standalone_bear_state = Path(env_coexist["XDG_STATE_HOME"]) / "bear"
        if not (standalone_bear_state / "workspace_context.json").is_file():
            raise AssertionError("Standalone default did not write to $XDG_STATE_HOME/bear")
        if sha256_file(sentinel_file) != sentinel_hash or (legacy_sibling / "runtime_state.json").exists():
            raise AssertionError("Standalone default silently touched sibling workbenchos directory")

        default_sock = Path(env_coexist["XDG_RUNTIME_DIR"]) / "bear" / "bear.sock"
        legacy_sock = Path(env_coexist["XDG_RUNTIME_DIR"]) / "bjarki" / "bear.sock"
        svc_co, err_co = start_surface_service(bear_bin, env_coexist, coexist_dir, default_sock)
        if legacy_sock.exists():
            raise AssertionError("Default --service unexpectedly created legacy bjarki/bear.sock")
        send_surface_chat(default_sock, "coexist-1", "What can you currently help me with?")
        rc_co, _, err_co_text = stop_surface_service(svc_co, err_co, signal.SIGTERM)
        if rc_co != 0 or default_sock.exists():
            raise AssertionError(f"Default coexistence service failed: rc={rc_co}, err={err_co_text!r}")

        # Explicit legacy opt-in still honored when requested
        env_legacy_optin = dict(env_coexist)
        env_legacy_optin["WORKBENCH_STATE_DIR"] = str(tmp_path / "explicit_legacy_state")
        env_legacy_optin["WORKBENCH_SOCKET_DIR"] = "bjarki"
        svc_leg, err_leg = start_surface_service(bear_bin, env_legacy_optin, coexist_dir, legacy_sock)
        send_surface_chat(legacy_sock, "legacy-optin-1", "What can you currently help me with?")
        rc_leg, _, _ = stop_surface_service(svc_leg, err_leg, signal.SIGTERM)
        if rc_leg != 0 or not (Path(env_legacy_optin["WORKBENCH_STATE_DIR"]) / "runtime_state.json").is_file():
            raise AssertionError("Explicit WORKBENCH_STATE_DIR / WORKBENCH_SOCKET_DIR opt-in failed")
        report["checks"]["standalone_coexistence_default_namespace"] = {
            "status": "PASS",
            "default_state_dir": "$XDG_STATE_HOME/bear",
            "default_socket": "$XDG_RUNTIME_DIR/bear/bear.sock",
            "legacy_sibling_preserved": True,
        }

        # 6. Mandatory 3-cycle orderly Surface SIGTERM restart regression
        cycle_dir = tmp_path / "run_surface_cycles"
        env_cycle = make_isolated_env(cycle_dir, ai_provider="none")
        cycle_sock = cycle_dir / "xdg-runtime" / "bear" / "bear.sock"
        cycle_records = []
        for idx in range(1, 4):
            proc, chunks = start_surface_service(bear_bin, env_cycle, cycle_dir, cycle_sock)
            resp = send_surface_chat(
                cycle_sock, f"cycle-{idx}", "What can you currently help me with?"
            )
            rc, _, err_text = stop_surface_service(proc, chunks, signal.SIGTERM)
            if rc != 0:
                raise AssertionError(f"Surface cycle {idx} SIGTERM exited {rc}: {err_text!r}")
            for marker in (
                "event=service.shutdown_requested signal=SIGTERM",
                "event=socket.cleanup outcome=removed",
                "event=service.stopped clean_shutdown=true",
            ):
                if marker not in err_text:
                    raise AssertionError(f"Surface cycle {idx} stderr missing {marker!r}:\n{err_text}")
            if cycle_sock.exists() or cycle_sock.is_symlink():
                raise AssertionError(f"Surface cycle {idx} left socket behind: {cycle_sock}")
            rec_proc, rec_fields = read_recovery_status(bear_bin, env_cycle)
            assert_recovery_clean(bear_bin, env_cycle)
            (output_dir / f"surface_cycle_{idx}_stderr.txt").write_text(err_text, encoding="utf-8")
            (output_dir / f"surface_cycle_{idx}_recovery.txt").write_text(rec_proc.stdout, encoding="utf-8")
            cycle_records.append(
                {
                    "cycle": idx,
                    "exit_code": rc,
                    "response_status": resp["status"],
                    "socket_absent_after_stop": True,
                    "recovery_metadata": rec_fields,
                }
            )
        report["checks"]["orderly_surface_restart_cycles"] = {
            "status": "PASS",
            "cycles_completed": 3,
            "cycles": cycle_records,
        }

        # 7. Orderly Surface SIGINT shutdown
        sigint_dir = tmp_path / "run_sigint"
        env_sigint = make_isolated_env(sigint_dir, ai_provider="none")
        sock_sigint = sigint_dir / "xdg-runtime" / "bear" / "bear.sock"
        proc_int, chunks_int = start_surface_service(bear_bin, env_sigint, sigint_dir, sock_sigint)
        send_surface_chat(sock_sigint, "sigint-1", "What can you currently help me with?")
        rc_int, _, err_int = stop_surface_service(proc_int, chunks_int, signal.SIGINT)
        if rc_int != 0 or "signal=SIGINT" not in err_int or "outcome=removed" not in err_int:
            raise AssertionError(f"Surface SIGINT shutdown failed: rc={rc_int}, err={err_int!r}")
        if sock_sigint.exists() or sock_sigint.is_symlink():
            raise AssertionError("Surface SIGINT left socket on disk")
        rec_int = assert_recovery_clean(bear_bin, env_sigint)
        (output_dir / "surface_sigint_stderr.txt").write_text(err_int, encoding="utf-8")
        report["checks"]["surface_sigint_shutdown"] = {
            "status": "PASS",
            "exit_code": rc_int,
            "recovery_metadata": rec_int,
        }

        # 8. Orderly Surface shutdown with incomplete client request held open
        incomp_dir = tmp_path / "run_incomplete_client"
        env_incomp = make_isolated_env(incomp_dir, ai_provider="none")
        sock_incomp = incomp_dir / "xdg-runtime" / "bear" / "bear.sock"
        proc_incomp, chunks_incomp = start_surface_service(bear_bin, env_incomp, incomp_dir, sock_incomp)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as partial_client:
            partial_client.connect(str(sock_incomp))
            partial_client.sendall(b'{"contract":"bear.surface.request.v1"')
            time.sleep(0.05)
            t_stop = time.monotonic()
            rc_incomp, _, err_incomp = stop_surface_service(proc_incomp, chunks_incomp, signal.SIGTERM)
            stop_ms = round((time.monotonic() - t_stop) * 1000.0, 2)
        if (
            rc_incomp != 0
            or "event=socket.request_aborted reason=shutdown" not in err_incomp
            or "event=service.stopped clean_shutdown=true" not in err_incomp
            or sock_incomp.exists()
        ):
            raise AssertionError(
                f"Incomplete client shutdown failed: rc={rc_incomp}, err={err_incomp!r}"
            )
        assert_recovery_clean(bear_bin, env_incomp)
        (output_dir / "incomplete_client_stderr.txt").write_text(err_incomp, encoding="utf-8")
        report["checks"]["shutdown_with_incomplete_client_request"] = {
            "status": "PASS",
            "exit_code": rc_incomp,
            "shutdown_elapsed_ms": stop_ms,
        }

        # 9. Real unexpected SIGKILL termination -> stale socket refusal -> manual cleanup -> RECOVERING -> clean exit
        kill_dir = tmp_path / "run_sigkill_recover"
        env_kill = make_isolated_env(kill_dir, ai_provider="none")
        sock_kill = kill_dir / "xdg-runtime" / "bear" / "bear.sock"
        proc_k, _ = start_surface_service(bear_bin, env_kill, kill_dir, sock_kill)
        send_surface_chat(sock_kill, "before-kill", "What can you currently help me with?")
        proc_k.kill()
        rc_kill = proc_k.wait(timeout=5)
        if rc_kill != -9 or not sock_kill.exists():
            raise AssertionError(f"SIGKILL crash setup unexpected: rc={rc_kill}, sock_exists={sock_kill.exists()}")

        rec_after_kill_proc, rec_after_kill = read_recovery_status(bear_bin, env_kill)
        (output_dir / "sigkill_recovery_status.txt").write_text(rec_after_kill_proc.stdout, encoding="utf-8")
        if rec_after_kill.get("clean_shutdown") != "false":
            raise AssertionError(f"Expected clean_shutdown=false after SIGKILL, got {rec_after_kill!r}")

        # Next direct service start must refuse to delete stale socket
        stale_retry = subprocess.run(
            [str(bear_bin), "--service"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            cwd=str(kill_dir),
            env=env_kill,
            timeout=10,
            check=False,
        )
        if (
            stale_retry.returncode == 0
            or "stale BEAR Surface socket requires manual cleanup" not in stale_retry.stderr
            or not sock_kill.exists()
        ):
            raise AssertionError(
                f"Stale socket refusal failed: rc={stale_retry.returncode}, err={stale_retry.stderr!r}"
            )
        (output_dir / "stale_socket_retry_stderr.txt").write_text(stale_retry.stderr, encoding="utf-8")

        # Operator manually removes stale socket, then boots interactive to enter RECOVERING and shut down cleanly
        sock_kill.unlink()
        p_rec = run_interactive(bear_bin, ["recovery.status", "exit"], env_kill, kill_dir)
        out_rec = p_rec.stdout.decode("utf-8", errors="replace")
        (output_dir / "sigkill_recovery_stdout.txt").write_text(out_rec, encoding="utf-8")
        if p_rec.returncode != 0 or "Recovery Mode:          RECOVERING" not in out_rec:
            raise AssertionError(f"Recovery after real SIGKILL failed: rc={p_rec.returncode}, out={out_rec!r}")
        assert_recovery_clean(bear_bin, env_kill)
        report["checks"]["unexpected_sigkill_stale_socket_and_recovery"] = {
            "status": "PASS",
            "sigkill_exit_code": rc_kill,
            "stale_retry_exit_code": stale_retry.returncode,
            "recovery_session_exit_code": p_rec.returncode,
        }

        # 10. Real SafeMode threshold (3 consecutive real SIGKILL crashes -> 4th launch enters SAFE_MODE)
        safe_dir = tmp_path / "run_real_safemode"
        env_safe = make_isolated_env(safe_dir, ai_provider="none")
        sock_safe = safe_dir / "xdg-runtime" / "bear" / "bear.sock"
        sigkill_rcs = []
        for crash_num in range(1, 4):
            pk, _ = start_surface_service(bear_bin, env_safe, safe_dir, sock_safe)
            pk.kill()
            sigkill_rcs.append(pk.wait(timeout=5))
            if sock_safe.exists():
                sock_safe.unlink()
        _, rec_before_4th = read_recovery_status(bear_bin, env_safe)
        if rec_before_4th.get("clean_shutdown") != "false":
            raise AssertionError(f"Expected clean_shutdown=false before 4th boot: {rec_before_4th!r}")

        p_safe = run_interactive(bear_bin, ["recovery.status", "exit"], env_safe, safe_dir)
        out_safe = p_safe.stdout.decode("utf-8", errors="replace")
        err_safe = p_safe.stderr.decode("utf-8", errors="replace")
        (output_dir / "safemode_stdout.txt").write_text(out_safe + err_safe, encoding="utf-8")
        if (
            p_safe.returncode != 1
            or "ENTERING SAFE MODE" not in out_safe
            or "Consecutive crashes: 3" not in out_safe
            or "Recovery mode: SAFE_MODE" not in out_safe
            or "BEAR startup error" not in err_safe
        ):
            raise AssertionError(
                f"Real SafeMode threshold check failed: rc={p_safe.returncode}, out={out_safe!r}, err={err_safe!r}"
            )
        _, rec_after_safe = read_recovery_status(bear_bin, env_safe)
        if (
            rec_after_safe.get("consecutive_crashes") != "3"
            or rec_after_safe.get("recovery_mode") != "SAFE_MODE"
        ):
            raise AssertionError(f"Expected SAFE_MODE persisted after 3rd crash: {rec_after_safe!r}")
        report["checks"]["safemode_threshold_real_sigkill"] = {
            "status": "PASS",
            "sigkill_exit_codes": sigkill_rcs,
            "fourth_boot_exit_code": p_safe.returncode,
        }

        # 10b. Supported operator recovery, after the real threshold refusal.
        safe_state = Path(env_safe["BEAR_STATE_DIR"])
        original_records = {p.name: p.read_bytes() for p in safe_state.iterdir() if p.is_file()}
        original_boot = json.loads(original_records["runtime_state.json"])
        recovery_tool = pkg_root / "tools/recover_safe_mode.py"
        cmd = [sys.executable, str(recovery_tool), "--state-root", str(safe_state)]
        inspected = subprocess.run(cmd, capture_output=True, text=True, env=env_safe, timeout=10, check=True)
        if json.loads(inspected.stdout)["status"] != "ELIGIBLE_NO_CHANGES":
            raise AssertionError("SafeMode recovery inspection did not establish eligibility")
        if {p.name: p.read_bytes() for p in safe_state.iterdir() if p.is_file()} != original_records:
            raise AssertionError("SafeMode inspection changed persistent records")
        reset = subprocess.run(cmd + ["--confirm-reset"], capture_output=True, text=True, env=env_safe, timeout=10, check=True)
        reset_result = json.loads(reset.stdout)
        if reset_result["status"] != "RESET_PENDING_RECOVERING_BOOT":
            raise AssertionError("SafeMode reset did not report success")
        backup = safe_state / reset_result["backup"]
        if backup.read_bytes() != original_records["runtime_state.json"]:
            raise AssertionError("SafeMode backup differs from original boot record")
        if json.loads((safe_state / "runtime_state.json").read_bytes()) != {**original_boot, "consecutive_crashes": 0}:
            raise AssertionError("SafeMode reset changed unexpected boot fields")
        for name, original in original_records.items():
            if name != "runtime_state.json" and (safe_state / name).read_bytes() != original:
                raise AssertionError(f"SafeMode reset changed {name}")
        retry = run_interactive(bear_bin, ["recovery.status", "exit"], env_safe, safe_dir)
        retry_out = retry.stdout.decode("utf-8", errors="replace")
        (output_dir / "safemode_operator_recovery.json").write_text(reset.stdout, encoding="utf-8")
        (output_dir / "safemode_operator_retry.txt").write_text(retry_out + retry.stderr.decode("utf-8", errors="replace"), encoding="utf-8")
        if retry.returncode != 0 or "Recovery Mode:          RECOVERING" not in retry_out:
            raise AssertionError(f"SafeMode retry failed: {retry.returncode}")
        assert_recovery_clean(bear_bin, env_safe)
        report["checks"]["safemode_operator_recovery"] = {"status": "PASS", "retry_exit_code": retry.returncode, "backup_verified": True}

        # 11. Replacement socket / regular file / symlink protection during direct --service shutdown
        rep_dir = tmp_path / "run_replacement_protection"
        env_rep = make_isolated_env(rep_dir, ai_provider="none")
        sock_rep = rep_dir / "xdg-runtime" / "bear" / "bear.sock"

        # (a) Replacement regular file
        p_a, ch_a = start_surface_service(bear_bin, env_rep, rep_dir, sock_rep)
        sock_rep.unlink()
        sock_rep.write_bytes(b"sentinel-regular-file")
        rc_a, _, err_a = stop_surface_service(p_a, ch_a, signal.SIGTERM)
        if rc_a != 0 or "outcome=skipped_non_socket" not in err_a or sock_rep.read_bytes() != b"sentinel-regular-file":
            raise AssertionError(f"Replacement regular file not protected: rc={rc_a}, err={err_a!r}")
        sock_rep.unlink()

        # (b) Replacement symlink
        sentinel_target = rep_dir / "target.txt"
        sentinel_target.write_bytes(b"sentinel-symlink-target")
        p_b, ch_b = start_surface_service(bear_bin, env_rep, rep_dir, sock_rep)
        sock_rep.unlink()
        sock_rep.symlink_to(sentinel_target)
        rc_b, _, err_b = stop_surface_service(p_b, ch_b, signal.SIGTERM)
        if rc_b != 0 or "outcome=skipped_non_socket" not in err_b or not sock_rep.is_symlink() or sentinel_target.read_bytes() != b"sentinel-symlink-target":
            raise AssertionError(f"Replacement symlink not protected: rc={rc_b}, err={err_b!r}")
        sock_rep.unlink()

        # (c) Replacement socket (different inode)
        p_c, ch_c = start_surface_service(bear_bin, env_rep, rep_dir, sock_rep)
        sock_rep.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as other_sock:
            other_sock.bind(str(sock_rep))
            rc_c, _, err_c = stop_surface_service(p_c, ch_c, signal.SIGTERM)
            if rc_c != 0 or "outcome=skipped_identity_mismatch" not in err_c or not sock_rep.is_socket():
                raise AssertionError(f"Replacement socket not protected: rc={rc_c}, err={err_c!r}")
        if sock_rep.exists():
            sock_rep.unlink()
        (output_dir / "replacement_protection_stderr.txt").write_text(
            f"--- regular ---\n{err_a}\n--- symlink ---\n{err_b}\n--- different_inode_socket ---\n{err_c}\n",
            encoding="utf-8",
        )
        report["checks"]["replacement_socket_file_protection"] = {
            "status": "PASS",
            "regular_file_exit_code": rc_a,
            "symlink_exit_code": rc_b,
            "different_inode_socket_exit_code": rc_c,
        }

        # 12. Inherited-fd LISTEN_PID/LISTEN_FDS=1 activation protocol preserves activator socket ownership
        act_dir = tmp_path / "run_inherited_fd_activation"
        env_act = make_isolated_env(act_dir, ai_provider="none")
        sock_act = act_dir / "xdg-runtime" / "bear" / "bear.sock"
        sock_act.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(sock_act.parent, 0o700)
        act_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        act_listener.bind(str(sock_act))
        os.chmod(sock_act, 0o600)
        act_listener.listen(8)
        raw_act_fd = act_listener.fileno()

        def dup_listener_to_fd3() -> None:
            if raw_act_fd != 3:
                os.dup2(raw_act_fd, 3)
            os.set_inheritable(3, True)

        try:
            proc_act = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    (
                        'import os, sys; '
                        'os.environ["LISTEN_PID"] = str(os.getpid()); '
                        'os.environ["LISTEN_FDS"] = "1"; '
                        'os.execv(sys.argv[1], [sys.argv[1], "--service"])'
                    ),
                    str(bear_bin),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(act_dir),
                env=env_act,
                pass_fds=(raw_act_fd, 3) if raw_act_fd != 3 else (3,),
                preexec_fn=dup_listener_to_fd3,
            )
            ch_act = wait_for_service(proc_act, sock_act)
            send_surface_chat(sock_act, "act-1", "What can you currently help me with?")
            rc_act, _, err_act = stop_surface_service(proc_act, ch_act, signal.SIGTERM)
            if (
                rc_act != 0
                or "event=socket.cleanup outcome=external_owner" not in err_act
                or "event=service.stopped clean_shutdown=true" not in err_act
                or not sock_act.is_socket()
            ):
                raise AssertionError(
                    f"Inherited-fd activation check failed: rc={rc_act}, sock={sock_act.exists()}, err={err_act!r}"
                )
        finally:
            act_listener.close()
        assert_recovery_clean(bear_bin, env_act)
        (output_dir / "inherited_fd_activation_stderr.txt").write_text(err_act, encoding="utf-8")
        report["checks"]["inherited_fd_activation_protocol"] = {
            "status": "PASS",
            "exit_code": rc_act,
            "activator_socket_retained": True,
            "systemd_user_manager_activation": (
                "NOT_RUN (direct inherited-fd LISTEN_PID/LISTEN_FDS=1 protocol verified; "
                "live systemctl --user socket activation requires authorized systemd session verification)"
            ),
        }

        # 13. Concurrent-instance rejection + idle memory/CPU measurement on --service + orderly exit
        svc_dir = tmp_path / "run_service"
        env_svc = make_isolated_env(svc_dir, ai_provider="none")
        sock_path = svc_dir / "xdg-runtime" / "bear" / "bear.sock"
        svc_proc, svc_chunks = start_surface_service(bear_bin, env_svc, svc_dir, sock_path)
        try:
            dup_repl = run_interactive(bear_bin, ["exit"], env_svc, svc_dir)
            if dup_repl.returncode == 0:
                raise AssertionError("Concurrent interactive instance unexpectedly succeeded")
            dup_svc = subprocess.run(
                [str(bear_bin), "--service"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                cwd=str(svc_dir),
                env=env_svc,
                timeout=10,
                check=False,
            )
            if dup_svc.returncode == 0:
                raise AssertionError("Concurrent --service instance unexpectedly succeeded")

            send_surface_chat(sock_path, "lifecycle-ping", "What can you currently help me with?")

            rss_kib = read_proc_rss_kib(svc_proc.pid)
            ticks_0 = read_proc_cpu_ticks(svc_proc.pid)
            t_cpu0 = time.monotonic()
            time.sleep(2.0)
            ticks_1 = read_proc_cpu_ticks(svc_proc.pid)
            dt_cpu = time.monotonic() - t_cpu0
            clk_tck = os.sysconf("SC_CLK_TCK")
            idle_cpu_pct = round(((ticks_1 - ticks_0) / clk_tck) / dt_cpu * 100.0, 3)

            rc_svc, _, err_svc = stop_surface_service(svc_proc, svc_chunks, signal.SIGTERM)
            if rc_svc != 0 or sock_path.exists():
                raise AssertionError(f"Primary service orderly stop failed: rc={rc_svc}, err={err_svc!r}")
            assert_recovery_clean(bear_bin, env_svc)
        finally:
            if svc_proc.poll() is None:
                svc_proc.kill()
                svc_proc.wait(timeout=5)
        report["checks"]["concurrent_instance_rejection"] = {
            "status": "PASS",
            "service_exit_code": rc_svc,
        }

        # 14. Unreachable Ollama + worker gate
        closed_port = find_unused_loopback_port()
        unreach_dir = tmp_path / "run_unreachable_ollama"
        env_unreach = make_isolated_env(unreach_dir, ai_provider="ollama", ollama_url=f"http://127.0.0.1:{closed_port}")
        p_unreach = run_interactive(bear_bin, ["models.list", "worker.propose edit file", "exit"], env_unreach, unreach_dir)
        out_unreach = p_unreach.stdout.decode("utf-8", errors="replace")
        if p_unreach.returncode != 0 or "UNREACHABLE TRANSPORT" not in out_unreach or "Worker proposal failed" not in out_unreach:
            raise AssertionError(f"Unreachable Ollama / worker gate failed: rc={p_unreach.returncode}, out={out_unreach!r}")
        report["checks"]["unreachable_ollama_and_worker_gate"] = {"status": "PASS"}

        # 15. bear doctor --json
        doc_proc = subprocess.run(
            [str(bear_bin), "doctor", "--json"],
            capture_output=True,
            text=True,
            env=env1,
            timeout=15,
            check=False,
        )
        doc_json = json.loads(doc_proc.stdout)
        if "CONTAINMENT NOT EXECUTION-VERIFIED" not in doc_json["summary"]["overall_status"]:
            raise AssertionError(f"Unexpected doctor overall_status: {doc_json['summary']!r}")
        report["checks"]["bear_doctor_json"] = {
            "status": "PASS",
            "exit_code": doc_proc.returncode,
            "overall_status": doc_json["summary"]["overall_status"],
        }

        # 16. Configuration conflict fail-closed
        conflict_env = dict(env1)
        conflict_env["WORKBENCH_STATE_DIR"] = str(tmp_path / "other-state")
        p_conf = subprocess.run(
            [str(bear_bin), "--recovery-status"],
            capture_output=True,
            text=True,
            env=conflict_env,
            timeout=10,
            check=False,
        )
        if p_conf.returncode == 0:
            raise AssertionError("Conflicting BEAR_STATE_DIR vs WORKBENCH_STATE_DIR did not fail closed")
        report["checks"]["config_conflict_fail_closed"] = {"status": "PASS", "exit_code": p_conf.returncode}

        # 17. Record binary sizes before removal check
        bear_size_bytes = bear_bin.stat().st_size
        init_size_bytes = init_bin.stat().st_size

        # 18. Non-destructive package removal retains user data
        shutil.rmtree(pkg_root)
        retained_files = [
            run1_dir / "bear-state" / "workspace_context.json",
            run1_dir / "bear-state" / "runtime_state.json",
            run1_dir / "bear-state" / "machine_profile.json",
        ]
        for rf in retained_files:
            if not rf.is_file():
                raise AssertionError(f"Retained state file missing after package removal: {rf}")
        ws_data = json.loads((run1_dir / "bear-state" / "workspace_context.json").read_text(encoding="utf-8"))
        if ws_data.get("active_project") != "standalone-alpha":
            raise AssertionError(f"Retained workspace_context corrupted: {ws_data!r}")
        report["checks"]["removal_retains_state"] = {"status": "PASS"}

        report["metrics"] = {
            "bear_binary_bytes": bear_size_bytes,
            "bear_capsule_init_bytes": init_size_bytes,
            "tarball_bytes": report["tarball_bytes"],
            "cold_interactive_session_ms": cold_ms,
            "warm_interactive_session_ms": warm_ms,
            "service_idle_vm_rss_kib": rss_kib,
            "service_idle_cpu_percent_2s": idle_cpu_pct,
        }

    legacy_after = snapshot_legacy_workbench_state()
    if legacy_before != legacy_after:
        raise AssertionError(f"Legacy ~/.local/state/workbenchos mutated: before={legacy_before}, after={legacy_after}")
    report["checks"]["isolated_from_legacy_workbenchos"] = {"status": "PASS"}
    report["overall_status"] = "PASS"

    (output_dir / "standalone_lifecycle_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print(f"Standalone lifecycle & packaging qualification PASS -> {output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
