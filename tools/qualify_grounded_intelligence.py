#!/usr/bin/env python3
"""Reproducible executable-level qualification harness for BEAR DP1 grounded intelligence.

Exercises the actual compiled `intelligence-core` binary across:
  1. Unsupported historical CLI invocations (must fail closed with exit code 2).
  2. Interactive terminal REPL (launched with no arguments; stdin/stdout/stderr).
  3. Background Surface Unix socket service (`--service`; newline-delimited JSON
     using `bear.surface.request.v1` / `bear.surface.response.v1`).

All execution runs in isolated disposable directories with an isolated loopback
mock Ollama HTTP server and never modifies live user BEAR state or live StateMemory.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


SURFACE_REQUEST_CONTRACT = "bear.surface.request.v1"
SURFACE_RESPONSE_CONTRACT = "bear.surface.response.v1"
SURFACE_REQUEST_TYPE_CHAT_SUBMIT = "chat.submit"

FIVE_QUESTIONS: list[tuple[str, str, list[str], list[str]]] = [
    (
        "qualification-q1",
        "What hardware is installed on my computer?",
        [
            "I understood this as: hardware.show",
            "MACHINE PROFILE",
            "RUNTIME MANAGED RESOURCE BUDGETS",
        ],
        [],
    ),
    (
        "qualification-q2",
        "What do you know about my development projects?",
        [
            "I understood this as: memory.project.show",
            "DEVELOPMENT PROJECT AWARENESS",
            "Canonical project ID: project-000001",
            "Active Branch:   qual-branch",
            "1111111111111111111111111111111111111111",
            "BEAR resource authority verified in isolated fixture",
        ],
        [],
    ),
    (
        "qualification-q3",
        "Is StateMemory connected and what information does it provide?",
        [
            "I understood this as: statememory.status",
            "STATEMEMORY STATUS",
            "Disconnected with validated cached evidence",
            "Revision:",
        ],
        [],
    ),
    (
        "qualification-q4",
        "What local AI models are available on my computer?",
        [
            "I understood this as: models.list",
            "LOCAL INTELLIGENCE STATUS",
            "qwen3.5:9b-q4_K_M",
            "INSTALLED (COLD)",
            "Installed model != inference-ready",
        ],
        [],
    ),
    (
        "qualification-q5",
        "What can you currently help me with?",
        [
            "I understood this as: help",
            "BEAR CAPABILITY & RUNTIME STATUS",
            "PermissionDenied - Gated in DP1",
        ],
        ["Active runtime services are operating normally."],
    ),
]

DIRECT_INFORMATIONAL_COMMANDS: list[tuple[str, list[str], list[str]]] = [
    (
        "hardware.show",
        ["MACHINE PROFILE", "RUNTIME MANAGED RESOURCE BUDGETS"],
        [],
    ),
    (
        "project.show",
        [
            "DEVELOPMENT PROJECT AWARENESS",
            "Canonical project ID: project-000001",
            "Active Branch:   qual-branch",
            "1111111111111111111111111111111111111111",
        ],
        [],
    ),
    (
        "statememory status",
        ["STATEMEMORY STATUS", "Disconnected with validated cached evidence"],
        [],
    ),
    (
        "models.list",
        ["LOCAL INTELLIGENCE STATUS", "qwen3.5:9b-q4_K_M", "INSTALLED (COLD)"],
        [],
    ),
    (
        "help",
        ["BEAR CAPABILITY & RUNTIME STATUS", "PermissionDenied - Gated in DP1"],
        ["Active runtime services are operating normally."],
    ),
]

SURFACE_DIRECT_CLI_COMMANDS: list[tuple[str, str]] = [
    ("qualification-cli-1", "hardware.show"),
    ("qualification-cli-2", "project.show"),
    ("qualification-cli-3", "statememory status"),
    ("qualification-cli-4", "models.list"),
    ("qualification-cli-5", "help"),
    ("qualification-cli-6", "worker.propose inspect files"),
]

CONFLICTING_ENV_KEYS = (
    "WORKBENCH_STATE_DIR",
    "WORKBENCH_SOCKET_DIR",
    "WORKBENCH_AI_PROVIDER",
    "WORKBENCH_OLLAMA_BASE_URL",
    "OLLAMA_BASE_URL",
    "WORKBENCH_OLLAMA_MODEL",
    "OLLAMA_MODEL",
    "WORKBENCH_OLLAMA_TIMEOUT_SECONDS",
    "OLLAMA_TIMEOUT_SECONDS",
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def build_surface_request(request_id: str, query: str) -> bytes:
    payload = {
        "contract": SURFACE_REQUEST_CONTRACT,
        "request_id": request_id,
        "type": SURFACE_REQUEST_TYPE_CHAT_SUBMIT,
        "query": query,
    }
    return (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")


def validate_surface_response(
    raw_line: bytes,
    expected_request_id: str,
    expected_status: str,
    expected_kind: str,
    expected_error: str | None,
    required_substrings: list[str],
    forbidden_substrings: list[str] | None = None,
) -> dict[str, Any]:
    if not raw_line.endswith(b"\n"):
        raise AssertionError(f"Surface response frame missing trailing newline: {raw_line!r}")
    data = json.loads(raw_line.decode("utf-8"))
    if data.get("contract") != SURFACE_RESPONSE_CONTRACT:
        raise AssertionError(f"Unexpected response contract: {data.get('contract')!r}")
    if data.get("request_id") != expected_request_id:
        raise AssertionError(
            f"Mismatched request_id: expected {expected_request_id!r}, got {data.get('request_id')!r}"
        )
    if data.get("status") != expected_status:
        raise AssertionError(
            f"Unexpected status for {expected_request_id}: expected {expected_status!r}, got {data.get('status')!r} (error={data.get('error')!r})"
        )
    if data.get("kind") != expected_kind:
        raise AssertionError(
            f"Unexpected kind for {expected_request_id}: expected {expected_kind!r}, got {data.get('kind')!r}"
        )
    if data.get("error") != expected_error:
        raise AssertionError(
            f"Unexpected error for {expected_request_id}: expected {expected_error!r}, got {data.get('error')!r}"
        )
    text = data.get("text", "")
    for needle in required_substrings:
        if needle not in text:
            raise AssertionError(
                f"Surface response for {expected_request_id} missing {needle!r}; text={text!r}"
            )
    for forbidden in forbidden_substrings or []:
        if forbidden in text:
            raise AssertionError(
                f"Surface response for {expected_request_id} contained forbidden text {forbidden!r}"
            )
    return data


def validate_terminal_segments(
    stdout_text: str,
    checks: list[tuple[str, list[str], list[str]]],
) -> list[dict[str, Any]]:
    if "BEAR runtime online." not in stdout_text:
        raise AssertionError("Interactive startup banner missing 'BEAR runtime online.'")
    parts = stdout_text.split("bear> ")
    # parts[0] is startup banner; parts[1..] correspond to each submitted line + exit
    if len(parts) < len(checks) + 2:
        raise AssertionError(
            f"Expected at least {len(checks) + 2} prompt segments in stdout, found {len(parts)}"
        )
    results: list[dict[str, Any]] = []
    for idx, (cmd, required, forbidden) in enumerate(checks, start=1):
        segment = parts[idx]
        for needle in required:
            if needle not in segment:
                raise AssertionError(
                    f"Terminal output for input #{idx} ({cmd!r}) missing {needle!r}; segment={segment!r}"
                )
        for bad in forbidden:
            if bad in segment:
                raise AssertionError(
                    f"Terminal output for input #{idx} ({cmd!r}) contained forbidden {bad!r}"
                )
        results.append({"index": idx, "input": cmd, "segment_bytes": len(segment.encode("utf-8"))})
    return results


def validate_unsupported_invocation(result: dict[str, Any], expected_exit_code: int = 2) -> None:
    if result["exit_code"] != expected_exit_code:
        raise AssertionError(
            f"Unsupported invocation {result['argv']} exited with {result['exit_code']}, expected {expected_exit_code}"
        )
    if not result["stderr"].strip():
        raise AssertionError(f"Unsupported invocation {result['argv']} produced empty stderr")


class MockOllamaServer:
    """Isolated local loopback mock Ollama server recording all requests."""

    def __init__(self) -> None:
        self.requests: list[dict[str, str]] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                with outer._lock:
                    outer.requests.append({"method": "GET", "path": self.path})
                if self.path == "/api/tags":
                    body = json.dumps(
                        {
                            "models": [
                                {
                                    "name": "qwen3.5:9b-q4_K_M",
                                    "model": "qwen3.5:9b-q4_K_M",
                                    "size": 5_000_000_000,
                                }
                            ]
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                elif self.path == "/api/ps":
                    body = json.dumps({"models": []}).encode("utf-8")
                    self.send_response(200)
                else:
                    body = json.dumps({"error": f"unexpected path {self.path}"}).encode("utf-8")
                    self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                with outer._lock:
                    outer.requests.append({"method": "POST", "path": self.path})
                body = b'{"error":"mutations or generation prohibited during qualification"}'
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self._httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2)


def seed_isolated_fixture(base_dir: Path, repo_root: Path, ollama_url: str) -> dict[str, Any]:
    bear_state = base_dir / "bear-state"
    ws_root = base_dir / "workspace" / "WorkbenchOS"
    sm_state = base_dir / "statememory-state"
    sm_runtime = base_dir / "statememory-runtime"
    xdg_runtime = base_dir / "xdg-runtime"

    bear_state.mkdir(parents=True, exist_ok=True)
    os.chmod(bear_state, 0o700)
    (ws_root / ".git" / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (ws_root / ".git" / "HEAD").write_text("ref: refs/heads/qual-branch\n", encoding="utf-8")
    (ws_root / ".git" / "refs" / "heads" / "qual-branch").write_text(
        "1111111111111111111111111111111111111111\n", encoding="utf-8"
    )

    pm_dir = bear_state / "project_memory"
    pm_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(pm_dir, 0o700)
    (pm_dir / "index.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "next_project_sequence": 2,
                "projects": {str(ws_root): "project-000001"},
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (pm_dir / "project-000001.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "project": {
                    "id": "project-000001",
                    "name": "WorkbenchOS",
                    "root_path": str(ws_root),
                    "approved_at": 1787124403,
                },
                "next_memory_sequence": 2,
                "active": [
                    {
                        "id": "memory-000001",
                        "kind": "CompletedMilestone",
                        "content": "BEAR resource authority verified in isolated fixture",
                        "created_at": 1787124554,
                        "source": "ExplicitUserCommand",
                        "supersedes": None,
                    }
                ],
                "archived": [],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (bear_state / "workspace_context.json").write_text(
        json.dumps({"active_project": "WorkbenchOS", "current_task": None}, indent=2),
        encoding="utf-8",
    )

    sm_export = sm_state / "export"
    sm_export.mkdir(parents=True, exist_ok=True)
    sm_runtime.mkdir(parents=True, exist_ok=True)
    fixture_snapshot = (
        repo_root
        / "tests"
        / "fixtures"
        / "statememory-bear-v1"
        / "snapshot-valid.json"
    )
    shutil.copyfile(fixture_snapshot, sm_export / "current-v1.json")

    xdg_runtime.mkdir(parents=True, exist_ok=True)
    os.chmod(xdg_runtime, 0o700)

    env = os.environ.copy()
    for key in CONFLICTING_ENV_KEYS:
        env.pop(key, None)
    env["BEAR_STATE_DIR"] = str(bear_state)
    env["STATEMEMORY_STATE_DIR"] = str(sm_state)
    env["STATEMEMORY_RUNTIME_DIR"] = str(sm_runtime)
    env["XDG_RUNTIME_DIR"] = str(xdg_runtime)
    env["BEAR_SOCKET_DIR"] = "bear-qual"
    env["BEAR_AI_PROVIDER"] = "ollama"
    env["BEAR_OLLAMA_BASE_URL"] = ollama_url
    env["BEAR_OLLAMA_MODEL"] = "qwen3.5:9b-q4_K_M"

    tracked_files = [
        bear_state / "workspace_context.json",
        pm_dir / "index.json",
        pm_dir / "project-000001.json",
    ]
    hashes_before = {str(p.relative_to(bear_state)): sha256_file(p) for p in tracked_files}

    return {
        "env": env,
        "bear_state": bear_state,
        "ws_root": ws_root,
        "xdg_runtime": xdg_runtime,
        "socket_path": xdg_runtime / "bear-qual" / "bear.sock",
        "tracked_files": tracked_files,
        "hashes_before": hashes_before,
        "fixture_snapshot_sha256": sha256_file(fixture_snapshot),
    }


def verify_post_run_immutability(fixture: dict[str, Any]) -> dict[str, str]:
    bear_state: Path = fixture["bear_state"]
    hashes_after = {
        str(p.relative_to(bear_state)): sha256_file(p) for p in fixture["tracked_files"]
    }
    if hashes_after != fixture["hashes_before"]:
        raise AssertionError(
            f"Protected state files mutated during qualification: before={fixture['hashes_before']}, after={hashes_after}"
        )
    capsules_dir = bear_state / "capsules"
    if capsules_dir.exists() and any(capsules_dir.iterdir()):
        raise AssertionError(f"Unexpected capsule artifacts created: {list(capsules_dir.iterdir())}")
    return hashes_after


def run_unsupported_cli_checks(
    binary: Path, output_dir: Path, base_env: dict[str, str]
) -> list[dict[str, Any]]:
    cases = [
        ("unsupported_ai", [str(binary), "ai", "What hardware is installed on my computer?"]),
        ("unsupported_surface", [str(binary), "surface", "chat", "--json"]),
    ]
    results = []
    for label, argv in cases:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=base_env,
            timeout=10,
            check=False,
        )
        (output_dir / f"{label}_stdout.txt").write_bytes(proc.stdout)
        (output_dir / f"{label}_stderr.txt").write_bytes(proc.stderr)
        rec = {
            "label": label,
            "argv": argv,
            "exit_code": proc.returncode,
            "stdout": proc.stdout.decode("utf-8", errors="replace"),
            "stderr": proc.stderr.decode("utf-8", errors="replace"),
        }
        validate_unsupported_invocation(rec, expected_exit_code=2)
        results.append(rec)
    return results


def run_terminal_qualification(
    binary: Path, repo_root: Path, output_dir: Path, ollama_url: str
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="bear-qual-terminal-") as tmp:
        fixture = seed_isolated_fixture(Path(tmp), repo_root, ollama_url)
        checks: list[tuple[str, list[str], list[str]]] = [
            (q, req, bad) for (_, q, req, bad) in FIVE_QUESTIONS
        ] + DIRECT_INFORMATIONAL_COMMANDS
        stdin_lines = [item[0] for item in checks] + ["exit"]
        stdin_bytes = ("\n".join(stdin_lines) + "\n").encode("utf-8")
        (output_dir / "terminal_stdin.txt").write_bytes(stdin_bytes)

        argv = [str(binary)]
        proc = subprocess.run(
            argv,
            input=stdin_bytes,
            capture_output=True,
            cwd=tmp,
            env=fixture["env"],
            timeout=30,
            check=False,
        )
        (output_dir / "terminal_stdout.txt").write_bytes(proc.stdout)
        (output_dir / "terminal_stderr.txt").write_bytes(proc.stderr)

        if proc.returncode != 0:
            raise AssertionError(
                f"Interactive terminal exited with {proc.returncode}; stderr={proc.stderr.decode('utf-8', errors='replace')!r}"
            )
        stdout_text = proc.stdout.decode("utf-8", errors="replace")
        segment_summary = validate_terminal_segments(stdout_text, checks)
        hashes_after = verify_post_run_immutability(fixture)

        meta = {
            "argv": argv,
            "cwd": tmp,
            "exit_code": proc.returncode,
            "fixture_snapshot_sha256": fixture["fixture_snapshot_sha256"],
            "tracked_state_hashes_before": fixture["hashes_before"],
            "tracked_state_hashes_after": hashes_after,
            "segments": segment_summary,
        }
        (output_dir / "terminal_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta


def wait_for_surface_ready(proc: subprocess.Popen[bytes], socket_path: Path, stderr_chunks: list[bytes]) -> None:
    def drain_stderr() -> None:
        assert proc.stderr is not None
        while True:
            chunk = proc.stderr.readline()
            if not chunk:
                break
            stderr_chunks.append(chunk)

    reader = threading.Thread(target=drain_stderr, daemon=True)
    reader.start()

    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(
                f"--service exited prematurely with {proc.returncode}; stderr={b''.join(stderr_chunks)!r}"
            )
        joined = b"".join(stderr_chunks)
        if b"event=service.ready" in joined and socket_path.exists():
            return
        time.sleep(0.05)
    raise AssertionError(
        f"Timed out waiting for event=service.ready and {socket_path}; stderr={b''.join(stderr_chunks)!r}"
    )


def send_surface_ndjson(socket_path: Path, request_bytes: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10.0)
        sock.connect(str(socket_path))
        sock.sendall(request_bytes)
        buf = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                break
    return bytes(buf)


def run_surface_qualification(
    binary: Path, repo_root: Path, output_dir: Path, ollama_url: str
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="bear-qual-surface-") as tmp:
        fixture = seed_isolated_fixture(Path(tmp), repo_root, ollama_url)
        socket_path: Path = fixture["socket_path"]
        argv = [str(binary), "--service"]
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=tmp,
            env=fixture["env"],
        )
        stderr_chunks: list[bytes] = []
        raw_requests = bytearray()
        raw_responses = bytearray()
        transcript: list[dict[str, Any]] = []

        try:
            wait_for_surface_ready(proc, socket_path, stderr_chunks)

            for req_id, query, required, forbidden in FIVE_QUESTIONS:
                req_bytes = build_surface_request(req_id, query)
                resp_bytes = send_surface_ndjson(socket_path, req_bytes)
                raw_requests.extend(req_bytes)
                raw_responses.extend(resp_bytes)
                parsed = validate_surface_response(
                    resp_bytes,
                    expected_request_id=req_id,
                    expected_status="ok",
                    expected_kind="handled",
                    expected_error=None,
                    required_substrings=required,
                    forbidden_substrings=forbidden,
                )
                transcript.append(
                    {
                        "category": "natural_language_question",
                        "request_id": req_id,
                        "query": query,
                        "status": parsed["status"],
                        "kind": parsed["kind"],
                        "error": parsed.get("error"),
                        "response_bytes": len(resp_bytes),
                    }
                )

            for req_id, cmd in SURFACE_DIRECT_CLI_COMMANDS:
                req_bytes = build_surface_request(req_id, cmd)
                resp_bytes = send_surface_ndjson(socket_path, req_bytes)
                raw_requests.extend(req_bytes)
                raw_responses.extend(resp_bytes)
                parsed = validate_surface_response(
                    resp_bytes,
                    expected_request_id=req_id,
                    expected_status="rejected",
                    expected_kind="error",
                    expected_error="surface_direct_cli_not_allowed",
                    required_substrings=["Direct WorkbenchOS commands are not available"],
                )
                transcript.append(
                    {
                        "category": "direct_cli_rejection",
                        "request_id": req_id,
                        "query": cmd,
                        "status": parsed["status"],
                        "kind": parsed["kind"],
                        "error": parsed.get("error"),
                        "response_bytes": len(resp_bytes),
                    }
                )

            hashes_after = verify_post_run_immutability(fixture)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            stdout_bytes = proc.stdout.read() if proc.stdout else b""
            if proc.stderr:
                rem = proc.stderr.read()
                if rem:
                    stderr_chunks.append(rem)
            stderr_bytes = b"".join(stderr_chunks)

        if proc.returncode != 0:
            raise AssertionError(
                f"Expected orderly Surface SIGTERM exit code 0, got {proc.returncode}: {stderr_bytes.decode('utf-8', errors='replace')!r}"
            )
        if socket_path.exists() or socket_path.is_symlink():
            raise AssertionError(
                f"Expected directly owned Surface socket to be cleaned up on orderly SIGTERM: {socket_path}"
            )

        (output_dir / "surface_requests_raw.ndjson").write_bytes(bytes(raw_requests))
        (output_dir / "surface_responses_raw.ndjson").write_bytes(bytes(raw_responses))
        (output_dir / "surface_stdout.txt").write_bytes(stdout_bytes)
        (output_dir / "surface_stderr.txt").write_bytes(stderr_bytes)
        (output_dir / "surface_transcript.json").write_text(
            json.dumps(transcript, indent=2), encoding="utf-8"
        )

        meta = {
            "argv": argv,
            "cwd": tmp,
            "socket_basename": "bear-qual/bear.sock",
            "termination_returncode": proc.returncode,
            "fixture_snapshot_sha256": fixture["fixture_snapshot_sha256"],
            "tracked_state_hashes_before": fixture["hashes_before"],
            "tracked_state_hashes_after": hashes_after,
            "requests_count": len(transcript),
        }
        (output_dir / "surface_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta


def write_sha256_manifest(output_dir: Path) -> None:
    lines = []
    for path in sorted(output_dir.iterdir()):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            lines.append(f"{sha256_file(path)}  {path.name}")
    (output_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Qualify BEAR intelligence-core executable.")
    parser.add_argument(
        "--binary",
        default="target/release/bear",
        help="Path to compiled intelligence-core executable",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Directory to write raw qualification artifacts (should be outside git worktree)",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    binary = Path(args.binary)
    if not binary.is_absolute():
        binary = repo_root / binary
    if not binary.is_file():
        print(f"ERROR: intelligence-core binary not found at {binary}", file=sys.stderr)
        return 2

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    ollama = MockOllamaServer()
    ollama.start()
    ollama_url = f"http://127.0.0.1:{ollama.port}"
    try:
        base_env = os.environ.copy()
        for key in CONFLICTING_ENV_KEYS:
            base_env.pop(key, None)

        unsupported = run_unsupported_cli_checks(binary, output_dir, base_env)
        terminal = run_terminal_qualification(binary, repo_root, output_dir, ollama_url)
        surface = run_surface_qualification(binary, repo_root, output_dir, ollama_url)
    finally:
        ollama.stop()

    bad_ollama_reqs = [
        r
        for r in ollama.requests
        if r["method"] != "GET" or r["path"] not in ("/api/tags", "/api/ps")
    ]
    if bad_ollama_reqs:
        raise AssertionError(
            f"Unexpected Ollama requests during informational qualification: {bad_ollama_reqs}"
        )

    summary = {
        "binary_path": str(binary),
        "binary_sha256": sha256_file(binary),
        "mock_ollama_url": ollama_url,
        "mock_ollama_requests": ollama.requests,
        "unsupported_invocations": unsupported,
        "terminal": terminal,
        "surface": surface,
        "status": "PASS",
    }
    (output_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    write_sha256_manifest(output_dir)
    print(f"Qualification PASS: {len(FIVE_QUESTIONS)} questions + direct CLI + Surface verified -> {output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
