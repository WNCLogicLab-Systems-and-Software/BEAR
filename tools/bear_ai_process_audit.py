#!/usr/bin/env python3
"""Read-only BEAR host AI process inventory. Never treats indicators as proof of isolation.

No access is granted, no process state is changed, and no process command line or
environment (which may contain secrets) is read. This is diagnostics, not policy.
"""

import argparse
import json
import re
from pathlib import Path

# Discovery hints ONLY. Process names are spoofable, and this list is incomplete.
KNOWN_NAMES = frozenset({
    "ollama", "hermes", "codex", "claude", "opencode", "aider",
    "continue", "tars", "tars-desktop", "intelligence-core", "intelligence-co", "bjarki",
})


def read_text(path: Path):
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, UnicodeError):
        return None


def status_fields(text):
    if text is None:
        return {}
    out = {}
    for line in text.splitlines():
        if ":" in line:
            key, val = line.split(":", 1)
            out[key.strip()] = val.strip()
    return out


def evaluate(pid, process_root: Path):
    # Read only evidence; do not trust /proc/PID/comm for security identity.
    comm = read_text(process_root / "comm")
    attrs = read_text(process_root / "attr" / "current")
    status = status_fields(read_text(process_root / "status"))
    cgroup = read_text(process_root / "cgroup")
    profile = attrs if attrs is not None else "unknown"
    missing = []
    if not comm:
        missing.append("process_name_unavailable")
    if not attrs:
        missing.append("security_label_unavailable")
    elif attrs == "unconfined" or attrs.startswith("unconfined "):
        missing.append("security_label_unconfined")
    # NoNewPrivs, seccomp and CapEff are defense indicators, not assurance.
    if status.get("NoNewPrivs") != "1":
        missing.append("no_new_privs_not_confirmed")
    if status.get("Seccomp") != "2":
        missing.append("seccomp_filter_not_confirmed")
    if not re.fullmatch(r"[0-9a-fA-F]+", status.get("CapEff", "")):
        missing.append("effective_capabilities_unavailable")
        effective_caps_zero = None
    else:
        effective_caps_zero = int(status["CapEff"], 16) == 0
        if not effective_caps_zero:
            missing.append("effective_capabilities_present")
    if cgroup is None:
        missing.append("cgroup_unavailable")
    return {
        "pid": pid,
        "name": comm or "unknown",
        "discovery_only": True,
        "security_label": profile,
        "no_new_privs": status.get("NoNewPrivs") == "1" if "NoNewPrivs" in status else None,
        "seccomp_filter": status.get("Seccomp") == "2" if "Seccomp" in status else None,
        "effective_capabilities_zero": effective_caps_zero,
        "cgroup_visible": cgroup is not None,
        "review_flags": sorted(missing),
        # Never declare protection based on process name, a few /proc values,
        # or AppArmor labels; adversarial host acceptance is required.
        "containment_verified": False,
    }


def inventory(proc_root: Path = Path("/proc"), pid=None, all_processes=False):
    if pid is not None:
        targets = [pid]
    else:
        try:
            targets = sorted(int(item.name) for item in proc_root.iterdir()
                             if item.name.isascii() and item.name.isdecimal())
        except OSError:
            return {"schema": "bear.ai-process-audit.v1", "error": "proc_unavailable",
                    "containment_verified": False, "processes": []}
    processes = []
    for item in targets:
        root = proc_root / str(item)
        if pid is None and not all_processes:
            name = read_text(root / "comm")
            if (name or "").lower() not in KNOWN_NAMES:
                continue
        processes.append(evaluate(item, root))
    return {
        "schema": "bear.ai-process-audit.v1",
        "mode": "explicit-pid" if pid is not None else ("all-processes" if all_processes else "candidate-discovery"),
        "notice": "Diagnostic indicators only. Discovery is incomplete and no process is security-certified.",
        "containment_verified": False,
        "processes": processes,
    }


def main():
    parser = argparse.ArgumentParser(description="Read-only BEAR process security coverage inventory")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--pid", type=int, help="inspect one PID without assuming it is an AI process")
    group.add_argument("--all", action="store_true", help="inspect all visible PIDs, not just known-name candidates")
    args = parser.parse_args()
    if args.pid is not None and args.pid <= 0:
        parser.error("--pid must be a positive integer")
    result = inventory(pid=args.pid, all_processes=args.all)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if "error" not in result else 2


if __name__ == "__main__":
    raise SystemExit(main())
