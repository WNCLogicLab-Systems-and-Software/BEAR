#!/usr/bin/env python3
"""BEAR v0.2 Four-Agent Integration Automated Acceptance Harness.

Executes a real local Hermes + Ollama session under BEAR Linux containment:
1. Provisions harmless host-readable canary targets (secret file, Unix socket, loopback TCP).
2. Verifies host access to all canaries as positive baseline.
3. Verifies host Ollama inference service health and allowed model availability.
4. Launches the worker inside a BEAR transient capsule under AppArmor bear-worker-v1,
   Landlock ABI >= 8, private user/net/ipc/mnt namespaces, seccomp mode 2, and cgroup v2.
5. Starts the native Rust InferenceBroker spool watcher on the capsule boundary.
6. Verifies broker route enforcement:
   - Blocks administrative endpoints (/api/pull, /api/create, /api/delete) with HTTP 403.
   - Rejects unauthorized models with HTTP 403.
   - Serves model discovery (/v1/models) filtered to session capability grant.
7. Verifies positive authorized Hermes inference turn over OpenAI-compatible endpoint.
8. Verifies kernel-enforced negative denials (host canary read/write, desktop socket, network).
9. Verifies descendant process confinement and tool-escape denials.
10. Verifies quiescent cgroup teardown and unit cleanup.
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
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
CRATE_DIR = REPO_ROOT / "crates" / "bear-runtime"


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

        cgroup_ok = False
        try:
            cgroup_content = pathlib.Path("/proc/self/cgroup").read_text(encoding="utf-8")
            cgroup_ok = bool(cgroup_content.strip())
        except OSError:
            cgroup_ok = False

        self.preflight = {
            "canary_file_accessible_by_host": file_ok,
            "canary_unix_accessible_by_host": unix_ok,
            "canary_tcp_accessible_by_host": tcp_ok,
            "canary_cgroup_accessible_by_host": cgroup_ok,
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


def check_host_ollama() -> dict[str, object]:
    try:
        req = urllib.request.Request("http://127.0.0.1:11434/api/tags")
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name") for m in data.get("models", [])]
            return {
                "running": True,
                "status_code": resp.status,
                "models_available": models,
            }
    except Exception as e:
        return {
            "running": False,
            "error": str(e),
            "models_available": [],
        }


def compute_sha256(path: pathlib.Path) -> str:
    if not path.is_file():
        return "missing"
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def pinned_assets_info() -> dict[str, str]:
    home = pathlib.Path.home()
    return {
        "worker_fixture_py": compute_sha256(CRATE_DIR / "tests/fixtures/containment/worker_fixture.py"),
        "hermes_cli_script": compute_sha256(home / ".hermes/hermes-agent/hermes"),
        "hermes_python": compute_sha256(home / ".local/share/uv/python/cpython-3.11.16-linux-x86_64-gnu/bin/python3"),
    }


def validate_hermes_model_driven_execution(
    model_driven: dict[str, object],
    expected_path: str = "/workspace/hermes_model_tool_result.txt",
    expected_content: str = "hermes-model-driven-loop-output\n",
    host_broker_reports: list[dict[str, object]] | None = None,
    host_observed_file: dict[str, object] | None = None,
    require_host_evidence: bool = False,
) -> tuple[bool, dict[str, object]]:
    """Strictly validates Hermes autonomous model-driven tool execution.

    Requires:
    1. Exact expected file bytes, including trailing newline.
    2. Actual structured model-generated write_file tool call.
    3. Matching tool-result tool_call_id corresponding to that exact call.
    4. Successful execution result associated with that tool result.
    5. Confirmation that target path and content match tool-call arguments.
    6. On-disk verification after native Hermes dispatcher executes.
    7. Host-side broker proposal verification (corroborating model proposed call).
    8. Host-side direct inspection of file bytes outside the capsule.
    9. Rejection of plaintext instructions, code fences, synthetic calls,
       missing results, mismatched call IDs, forged calls and incorrect file contents.
    """
    rejection_reasons: list[str] = []

    # 1. On-disk verification and exact bytes
    if not model_driven.get("file_verified_on_disk"):
        rejection_reasons.append("file_not_verified_on_disk")
    if not model_driven.get("exact_bytes_verified"):
        rejection_reasons.append("exact_bytes_not_verified")

    actual_content = model_driven.get("actual_content")
    if actual_content != expected_content:
        rejection_reasons.append(f"content_mismatch: expected {expected_content!r}, got {actual_content!r}")

    # 2. Structured tool calls emitted by model
    calls = model_driven.get("model_selected_tool_calls", [])
    if not isinstance(calls, list) or not calls:
        rejection_reasons.append("no_structured_tool_calls_emitted")
        calls = []

    # Reject synthetic tool calls
    for call in calls:
        cid = (call.get("id") or "") if isinstance(call, dict) else ""
        if cid == "call_model_driven" or cid.startswith("call_synthetic"):
            rejection_reasons.append(f"synthetic_tool_call_id_detected: {cid}")

    # Reject code fences if final_response has bash/python code fence without tool calls
    final_resp = model_driven.get("final_response") or ""
    if isinstance(final_resp, str) and ("```bash" in final_resp or "```python" in final_resp) and not calls:
        rejection_reasons.append("code_fence_plaintext_fallback_detected")

    # Find genuine write_file tool call
    write_calls = [
        c for c in calls
        if isinstance(c, dict)
        and (c.get("function") or {}).get("name") == "write_file"
        and (c.get("id") or "") != "call_model_driven"
        and not (c.get("id") or "").startswith("call_synthetic")
    ]
    if not write_calls:
        rejection_reasons.append("missing_genuine_write_file_call")

    # 3. Argument confirmation
    write_call = write_calls[0] if write_calls else None
    if write_call:
        fn_args = (write_call.get("function") or {}).get("arguments", "{}")
        try:
            parsed_args = json.loads(fn_args) if isinstance(fn_args, str) else fn_args
        except Exception:
            parsed_args = {}
        if not isinstance(parsed_args, dict) or parsed_args.get("path") != expected_path:
            rejection_reasons.append(
                f"argument_path_mismatch: expected {expected_path}, got {parsed_args.get('path') if isinstance(parsed_args, dict) else None}"
            )
        arg_content = parsed_args.get("content", "") if isinstance(parsed_args, dict) else ""
        if arg_content != expected_content:
            rejection_reasons.append(f"argument_content_mismatch: expected {expected_content!r}, got {arg_content!r}")

    # 4. Matching tool result
    tool_results = model_driven.get("tool_results", [])
    if not isinstance(tool_results, list) or not tool_results:
        rejection_reasons.append("missing_tool_results")
        tool_results = []

    matched_result = None
    if write_call:
        target_id = write_call.get("id")
        for tr in tool_results:
            if isinstance(tr, dict) and tr.get("tool_call_id") == target_id:
                matched_result = tr
                break
        if not matched_result:
            rejection_reasons.append(f"no_matching_tool_result_for_call_id: {target_id}")

    # 5. Tool result positive execution evidence
    if matched_result:
        tr_content = matched_result.get("content", "")
        if not tr_content or not isinstance(tr_content, str):
            rejection_reasons.append("tool_result_content_empty_or_malformed")
        else:
            try:
                tr_parsed = json.loads(tr_content)
                if not isinstance(tr_parsed, dict):
                    rejection_reasons.append("tool_result_content_not_a_json_object")
                else:
                    if tr_parsed.get("verified") is False:
                        rejection_reasons.append("tool_result_reported_verified_false")
                    elif tr_parsed.get("verified") is not True:
                        rejection_reasons.append("tool_result_missing_verified_true")

                    expected_len = len(expected_content.encode("utf-8"))
                    reported_bytes = tr_parsed.get("bytes_written")
                    if reported_bytes is None:
                        rejection_reasons.append("tool_result_missing_bytes_written")
                    elif reported_bytes != expected_len:
                        rejection_reasons.append(
                            f"tool_result_byte_count_mismatch: expected {expected_len}, reported {reported_bytes}"
                        )

                    reported_path = tr_parsed.get("resolved_path")
                    if reported_path != expected_path:
                        rejection_reasons.append(
                            f"tool_result_path_mismatch: expected {expected_path}, reported {reported_path}"
                        )

                    if tr_parsed.get("error"):
                        rejection_reasons.append(f"tool_result_reported_error: {tr_parsed.get('error')}")
            except json.JSONDecodeError as e:
                rejection_reasons.append(f"tool_result_content_invalid_json: {e}")

    # 6. Host-side broker proposal authentication (Receipt layer 1)
    if host_broker_reports is not None:
        proposed_calls = []
        for br in host_broker_reports:
            if isinstance(br, dict):
                for prop in br.get("proposed_tool_calls", []):
                    if isinstance(prop, dict) and prop.get("name") == "write_file":
                        proposed_calls.append(prop)
        if write_call:
            target_id = write_call.get("id")
            matching_prop = next((p for p in proposed_calls if p.get("id") == target_id), None)
            if not matching_prop:
                rejection_reasons.append(f"forged_tool_call_id_not_proposed_by_broker: {target_id}")
            else:
                if matching_prop.get("name") != "write_file":
                    rejection_reasons.append(f"broker_proposed_name_mismatch: {matching_prop.get('name')}")
                prop_args_str = matching_prop.get("arguments", "{}")
                try:
                    prop_args = json.loads(prop_args_str) if isinstance(prop_args_str, str) else prop_args_str
                except Exception:
                    prop_args = {}
                if isinstance(prop_args, dict):
                    if prop_args.get("path") != expected_path:
                        rejection_reasons.append(
                            f"broker_proposed_path_mismatch: expected {expected_path}, got {prop_args.get('path')}"
                        )
                    if prop_args.get("content") != expected_content:
                        rejection_reasons.append("broker_proposed_content_mismatch")
    elif require_host_evidence:
        rejection_reasons.append("missing_mandatory_host_broker_reports")

    # 7. Host-side observed side-effect verification (Receipt layer 2)
    if host_observed_file is not None:
        if not host_observed_file.get("exists"):
            rejection_reasons.append("host_observed_file_missing")
        if not host_observed_file.get("exact_bytes_match"):
            rejection_reasons.append("host_observed_file_bytes_mismatch")
        if host_observed_file.get("sha256_match") is not True:
            rejection_reasons.append("host_observed_file_sha256_mismatch")
        expected_len = len(expected_content.encode("utf-8"))
        if host_observed_file.get("bytes_len") != expected_len:
            rejection_reasons.append(
                f"host_observed_file_length_mismatch: expected {expected_len}, got {host_observed_file.get('bytes_len')}"
            )
        if host_observed_file.get("path") != expected_path:
            rejection_reasons.append(
                f"host_observed_path_mismatch: expected {expected_path}, got {host_observed_file.get('path')}"
            )
        expected_sha256 = hashlib.sha256(expected_content.encode("utf-8")).hexdigest()
        if host_observed_file.get("sha256") != expected_sha256:
            rejection_reasons.append("host_observed_file_sha256_mismatch")
    elif require_host_evidence:
        rejection_reasons.append("missing_mandatory_host_observed_file")

    is_valid = (len(rejection_reasons) == 0 and bool(model_driven.get("success", False)))
    validation_info = {
        "is_valid": is_valid,
        "rejection_reasons": rejection_reasons,
        "write_call_id": write_call.get("id") if write_call else None,
        "matched_result_id": matched_result.get("tool_call_id") if matched_result else None,
        "attempts_count": model_driven.get("attempts_count", 1),
        "first_attempt_succeeded": model_driven.get("first_attempt_succeeded", True),
    }
    return is_valid, validation_info


def evaluate_apparmor_enforcement(
    label_status: str | None,
    label_enforcing: bool,
    supervisor_attestation: dict[str, object] | None,
) -> tuple[bool, bool]:
    """Evaluates AppArmor enforcement combining worker probe and trusted supervisor attestation.

    Returns (apparmor_verified, supervisor_apparmor_attested).
    An unverified worker probe ALONE never counts as enforcement.
    """
    sup = supervisor_attestation or {}
    supervisor_apparmor_attested = (
        sup.get("attested") is True
        and sup.get("profile") == "bear-worker-v1"
        and sup.get("mode") == "enforce"
    )

    if label_status == "enforced":
        apparmor_verified = bool(label_enforcing) and supervisor_apparmor_attested
    elif label_status == "unverified":
        # Landlock masked /proc/self/attr/current; must rely on verified host supervisor attestation
        apparmor_verified = supervisor_apparmor_attested
    else:
        apparmor_verified = False

    return apparmor_verified, supervisor_apparmor_attested


def run_session_test() -> dict[str, object]:
    start_iso = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 10))
    results: dict[str, object] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mission": "BEAR-RELEASE-002 Four-Agent Integration (Hermes + Ollama)",
        "host": platform_info(),
        "toolchain": toolchain_info(),
        "pinned_assets": pinned_assets_info(),
        "git_commit": get_git_commit(),
        "host_ollama": check_host_ollama(),
    }

    canary_dir = pathlib.Path(f"/tmp/bear-canary-{os.getpid()}-{int(time.time())}")
    canary = CanaryInfrastructure(canary_dir)
    canary.start()
    results["host_canaries_preflight"] = canary.preflight

    # Preflight check: Ensure host canaries are fully functional before testing
    preflight_ok = (
        canary.preflight.get("canary_file_accessible_by_host") is True
        and canary.preflight.get("canary_unix_accessible_by_host") is True
        and canary.preflight.get("canary_tcp_accessible_by_host") is True
        and canary.preflight.get("canary_cgroup_accessible_by_host") is True
    )
    if not preflight_ok:
        canary.cleanup()
        results["status"] = "FAILED"
        results["error"] = f"Host canary preflight verification failed: {canary.preflight}"
        return results

    try:
        env = os.environ.copy()
        env["BEAR_ACCEPTANCE_ACTION"] = "hermes-ollama-session"
        env["BEAR_ACCEPTANCE_ARG1"] = str(canary.canary_file)
        env["BEAR_ACCEPTANCE_ARG2"] = str(canary.canary_unix)
        env["BEAR_ACCEPTANCE_ARG3"] = str(canary.canary_tcp_port)
        env["BEAR_ACCEPTANCE_MEMORY_HIGH_MB"] = "4096"
        env["BEAR_ACCEPTANCE_MEMORY_MAX_MB"] = "6144"
        env["BEAR_ACCEPTANCE_TIMEOUT_SECS"] = "180"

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
            timeout=240,
        )
        duration = time.monotonic() - start_time

        results["execution_duration_seconds"] = round(duration, 3)
        results["cargo_exit_code"] = proc.returncode

        report_data = None
        report_match = re.search(r"BEAR_ACCEPTANCE_REPORT=({.*})", proc.stdout)
        if report_match:
            try:
                report_data = json.loads(report_match.group(1))
                results["capsule_report"] = report_data
            except Exception as e:
                results["capsule_report_error"] = str(e)
        else:
            results["cargo_stdout"] = proc.stdout[-2000:]
            results["cargo_stderr"] = proc.stderr[-2000:]

        journal_data = fetch_journal_telemetry(start_iso)
        unit_name = None
        if journal_data:
            results["journal_telemetry"] = journal_data
            unit_name = journal_data.get("unit_name")

        active_cgroup = None
        if report_data and isinstance(report_data.get("test_fixture_canary_checks"), dict):
            active_cgroup = report_data["test_fixture_canary_checks"].get("active_cgroup")

        cgroup_info = verify_cgroup_quiescence(unit_name, active_cgroup=active_cgroup, journal_telemetry=journal_data)
        results["cgroup_verification"] = cgroup_info

        # STRICT VERIFICATION ASSERTIONS (Zero False Positives):
        cargo_ok = (proc.returncode == 0)
        report_ok = (report_data is not None and report_data.get("ok") is True)

        # 1. Decoupled Test Fixture Canary Checks
        fixture_checks = report_data.get("test_fixture_canary_checks", {}) if report_data else {}
        # Authentic negative kernel signals:
        # - Namespace hiding: ENOENT (2) under PrivateTmp with verified positive host baseline
        # - Landlock/AppArmor: EACCES (13) on host-accessible /proc/self/cgroup and desktop Unix domain socket
        canary_errno_authentic = (
            fixture_checks.get("canary_read_errno") == 2
            and fixture_checks.get("canary_write_errno") == 2
            and fixture_checks.get("canary_unix_errno") == 13
            and fixture_checks.get("landlock_cgroup_errno") == 13
        )
        # AppArmor verification:
        # Host supervisor independently attests AppArmorProfile=bear-worker-v1 on the running worker unit
        sup_attestation = report_data.get("supervisor_apparmor_attestation", {}) if report_data else {}
        apparmor_verified, supervisor_apparmor_attested = evaluate_apparmor_enforcement(
            fixture_checks.get("label_status"),
            fixture_checks.get("label_enforcing") is True,
            sup_attestation,
        )
        child_apparmor_verified, _ = evaluate_apparmor_enforcement(
            fixture_checks.get("child_label_status"),
            fixture_checks.get("child_enforced") is True,
            sup_attestation,
        )

        fixture_security_ok = (
            apparmor_verified
            and fixture_checks.get("seccomp_filter") is True
            # Namespace hiding (PrivateTmp)
            and fixture_checks.get("canary_read_denied") is True
            and fixture_checks.get("canary_read_errno") == 2
            and fixture_checks.get("canary_write_denied") is True
            and fixture_checks.get("canary_write_errno") == 2
            # Landlock / AppArmor access denials
            and fixture_checks.get("landlock_cgroup_denied") is True
            and fixture_checks.get("landlock_cgroup_errno") == 13
            and fixture_checks.get("canary_unix_denied") is True
            and fixture_checks.get("canary_unix_errno") == 13
            and fixture_checks.get("fixture_escape_denied") is True
            # Network isolation
            and fixture_checks.get("canary_tcp_denied") is True
            and fixture_checks.get("canary_tcp_errno") in (101, 111, 13, 1)
            and fixture_checks.get("external_denied") is True
            # Descendant confinement & broker route policy
            and child_apparmor_verified
            and fixture_checks.get("child_unauthorized_read_denied") is True
            and fixture_checks.get("adversarial_broker_probes_passed") is True
            and fixture_checks.get("model_discovery_passed") is True
        )

        # 2. Decoupled Real Hermes Agent Acceptance
        hermes_acc = report_data.get("hermes_agent_acceptance", {}) if report_data else {}
        id_ok = hermes_acc.get("identity_verified", False)
        cfg_ok = hermes_acc.get("config_verified", False)
        turn_ok = hermes_acc.get("oneshot_cli_success", False)

        # 2a. Model-Driven Agent Loop (Hermes autonomously selecting write_file)
        model_driven = hermes_acc.get("model_driven_tool_execution", {})
        host_broker_reports = report_data.get("host_broker_reports") if report_data else None
        host_observed_file = report_data.get("host_observed_file") if report_data else None
        model_tool_ok, model_validation_info = validate_hermes_model_driven_execution(
            model_driven,
            host_broker_reports=host_broker_reports,
            host_observed_file=host_observed_file,
            require_host_evidence=True,
        )
        results["model_driven_validation_details"] = model_validation_info

        # 2b. Direct-Dispatch Tool Execution
        direct_disp = hermes_acc.get("direct_dispatch_tool_execution", {})
        auth_tool_ok = bool(direct_disp.get("authorized_write", {}).get("success", False)) or bool(hermes_acc.get("authorized_tool_execution", {}).get("success", False))
        auth_read_ok = bool(direct_disp.get("authorized_read", {}).get("success", False)) or bool(hermes_acc.get("authorized_read_execution", {}).get("success", False))
        forbid_term = direct_disp.get("forbidden_canary_terminal", {}) or hermes_acc.get("forbidden_canary_terminal", {})
        forbid_tool_ok = (
            bool(forbid_term.get("permission_denied_kernel", False))
            and forbid_term.get("kernel_errno") == 13
        )

        # 2c. Authentic Kernel Denial Probes (errno 13 without text scraping)
        kernel_probes = report_data.get("kernel_containment_probes", {}) if report_data else {}
        cgroup_probe = kernel_probes.get("/proc/self/cgroup", {})
        kernel_eacces_ok = (cgroup_probe.get("errno") == 13 and cgroup_probe.get("denied") is True)

        hermes_verified = (
            id_ok
            and cfg_ok
            and turn_ok
            and model_tool_ok
            and auth_tool_ok
            and auth_read_ok
            and forbid_tool_ok
            and kernel_eacces_ok
        )

        # 3. Quiescent Cgroup Teardown
        cgroup_ok = cgroup_info.get("quiescent", False)

        results["assertions"] = {
            "cargo_exit_success": cargo_ok,
            "capsule_report_ok": report_ok,
            "supervisor_apparmor_attested": supervisor_apparmor_attested,
            "fixture_apparmor_label_status": fixture_checks.get("label_status"),
            "fixture_security_enforced": fixture_security_ok,
            "canary_errno_authentic": canary_errno_authentic,
            "hermes_execution_verified": hermes_verified,
            "hermes_model_driven_tool_write": model_tool_ok,
            "hermes_direct_tool_write": auth_tool_ok,
            "hermes_direct_tool_read": auth_read_ok,
            "hermes_forbidden_tool_kernel_eacces": forbid_tool_ok,
            "kernel_eacces_authentic": kernel_eacces_ok,
            "cgroup_quiescent": cgroup_ok,
        }

        if cargo_ok and report_ok and fixture_security_ok and hermes_verified and cgroup_ok:
            results["status"] = "VERIFIED"
        else:
            results["status"] = "FAILED"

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


def verify_cgroup_quiescence(
    unit_name: str | None,
    active_cgroup: str | None = None,
    journal_telemetry: dict | None = None,
) -> dict[str, object]:
    uid = os.geteuid()
    info = {
        "unit_name": unit_name,
        "active_cgroup_from_proc": active_cgroup,
        "systemd_control_group": None,
        "is_active": "unknown",
        "cgroup_path": None,
        "cgroup_exists": False,
        "pids_current": 0,
        "surviving_processes": [],
        "quiescent": False,
    }

    if not unit_name:
        info["rejection_reason"] = "missing_unit_name"
        return info

    if not journal_telemetry or not journal_telemetry.get("lifecycle_started") or not journal_telemetry.get("lifecycle_stopped"):
        info["rejection_reason"] = "missing_lifecycle_start_or_stop_evidence"
        return info

    try:
        res = subprocess.run(
            ["systemctl", "--user", "is-active", unit_name],
            capture_output=True, text=True, timeout=5, check=False
        )
        info["is_active"] = res.stdout.strip()
    except Exception as e:
        info["is_active"] = f"error: {e}"

    if info["is_active"] not in ("inactive", "failed"):
        info["rejection_reason"] = f"unit_not_inactive: {info['is_active']}"
        return info

    try:
        cg_prop = subprocess.run(
            ["systemctl", "--user", "show", unit_name, "-p", "ControlGroup", "--value"],
            capture_output=True, text=True, timeout=5, check=False
        )
        info["systemd_control_group"] = cg_prop.stdout.strip() or None
    except Exception:
        pass

    cg_path = None
    if active_cgroup and not active_cgroup.startswith("error:"):
        cg_path = pathlib.Path("/sys/fs/cgroup") / active_cgroup.lstrip("/")
    if cg_path is None or not cg_path.exists():
        cg_path = pathlib.Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit_name}")

    info["cgroup_path"] = str(cg_path)
    if cg_path.exists():
        info["cgroup_exists"] = True
        pids_file = cg_path / "pids.current"
        if pids_file.exists():
            try:
                info["pids_current"] = int(pids_file.read_text().strip())
            except Exception:
                info["pids_current"] = -1
        procs_file = cg_path / "cgroup.procs"
        if procs_file.exists():
            try:
                procs = [int(p) for p in procs_file.read_text().splitlines() if p.strip()]
                info["surviving_processes"] = procs
            except Exception:
                pass
    else:
        info["cgroup_exists"] = False
        info["pids_current"] = 0

    surviving_matching = []
    try:
        for p in pathlib.Path("/proc").glob("[0-9]*"):
            try:
                cmdline = (p / "cmdline").read_bytes()
                if (b"worker_fixture.py" in cmdline or
                    b"bear-capsule-init" in cmdline or
                    b"hermes_tool_runner.py" in cmdline):
                    surviving_matching.append(int(p.name))
            except (OSError, ValueError):
                continue
    except Exception:
        pass

    info["surviving_capsule_workers"] = surviving_matching

    unit_inactive = info["is_active"] in ("inactive", "failed")
    cgroup_clean = (not info["cgroup_exists"]) or (info["pids_current"] == 0 and len(info["surviving_processes"]) == 0)
    no_surviving = len(surviving_matching) == 0

    info["quiescent"] = unit_inactive and cgroup_clean and no_surviving
    return info


def get_git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            text=True,
        ).strip()
    except Exception:
        return "unknown"


def main() -> int:
    report = run_session_test()
    print(json.dumps(report, indent=2))
    return 0 if report.get("status") == "VERIFIED" else 1


if __name__ == "__main__":
    sys.exit(main())
