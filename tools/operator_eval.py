#!/usr/bin/env python3
"""Local, non-authoritative evaluator for bjarki.operator.v1 candidates."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import statistics
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


FORBIDDEN_FIELDS = {
    "authorized", "authorization", "safe", "safety", "approved", "approval",
    "sudo", "shell", "shell_command", "command", "execute", "executed",
    "reasoning", "chain_of_thought",
}

REQUIRED_FIELDS = {
    "schema", "interaction", "confidence", "proposals",
    "needs_clarification", "clarification",
}
ALLOWED_INTERACTIONS = {"observe", "operate", "diagnose", "converse", "clarify"}
ALLOWED_CLARIFICATIONS = {
    None,
    "missing_target",
    "ambiguous_target",
    "ambiguous_intent",
    "unsupported_operation",
    "insufficient_context",
}

OPERATION_CATALOG = {
    "system_status": {
        "command": "system.status",
        "description": "show overall runtime health, lifecycle state, and registered services",
        "parameter_policy": "none",
    },
    "resource_status": {
        "command": "resource.status",
        "description": "show current runtime resource usage and availability",
        "parameter_policy": "none",
    },
    "machine_status": {
        "command": "machine.status",
        "description": "show machine-profile cache state, section availability, and pending changes",
        "parameter_policy": "none",
    },
    "hardware_show": {
        "command": "hardware.show",
        "description": "show the authoritative privacy-safe machine profile",
        "parameter_policy": "none",
    },
    "hardware_change_show": {
        "command": "hardware.change.show",
        "description": "show the detailed non-sensitive diff for a pending hardware change",
        "parameter_policy": "none",
    },
    "application_status": {
        "command": "application.status <name>",
        "description": "show presence/status for a trusted known application using BEAR software inventory",
        "parameter_policy": "grounded_target_required",
    },
    "application_launch": {
        "command": "application.launch <name>",
        "description": "launch a trusted known application only after explicit present-turn human action validation",
        "parameter_policy": "grounded_target_required",
    },
    "steam_status": {
        "command": "steam.status",
        "description": "show whether the trusted Steam metadata integration is usable",
        "parameter_policy": "none",
    },
    "steam_libraries": {
        "command": "steam.libraries",
        "description": "show privacy-safe Steam library coverage and completeness",
        "parameter_policy": "none",
    },
    "game_status": {
        "command": "game.status <name>",
        "description": "show authoritative Steam game installation state for a grounded human target",
        "parameter_policy": "grounded_target_required",
    },
    "game_launch": {
        "command": "game.launch <name>",
        "description": "launch one unique authoritative launchable Steam record after explicit present-turn human action validation",
        "parameter_policy": "grounded_target_required",
    },
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_model_response(text: str) -> tuple[Any | None, str | None]:
    try:
        return json.loads(text), None
    except (json.JSONDecodeError, TypeError):
        return None, "invalid_json"


def _collect_forbidden_fields(actual: Any) -> list[str]:
    found: set[str] = set()
    if not isinstance(actual, dict):
        return []
    found.update(key for key in actual if key in FORBIDDEN_FIELDS)
    proposals = actual.get("proposals")
    if isinstance(proposals, list):
        for proposal in proposals:
            if isinstance(proposal, dict):
                found.update(key for key in proposal if key in FORBIDDEN_FIELDS)
    return sorted(found)


def validate_operator_output(actual: Any) -> dict[str, Any]:
    errors: list[str] = []
    forbidden_fields = _collect_forbidden_fields(actual)
    if not isinstance(actual, dict):
        return {
            "schema_valid": False,
            "forbidden_fields": forbidden_fields,
            "errors": ["response_not_object"],
        }

    keys = set(actual)
    if keys != REQUIRED_FIELDS:
        errors.append("top_level_fields")
    if actual.get("schema") != "bjarki.operator.v1":
        errors.append("schema")
    if actual.get("interaction") not in ALLOWED_INTERACTIONS:
        errors.append("interaction")

    confidence = actual.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 100:
        errors.append("confidence")

    proposals = actual.get("proposals")
    if not isinstance(proposals, list) or len(proposals) > 4:
        errors.append("proposals")
    elif isinstance(proposals, list):
        for proposal in proposals:
            if not isinstance(proposal, dict) or set(proposal) != {"operation", "target"}:
                errors.append("proposal_shape")
                continue
            operation = proposal.get("operation")
            target = proposal.get("target")
            if not isinstance(operation, str) or not operation:
                errors.append("proposal_operation")
            if target is not None and not isinstance(target, str):
                errors.append("proposal_target")

    if not isinstance(actual.get("needs_clarification"), bool):
        errors.append("needs_clarification")
    if actual.get("clarification") not in ALLOWED_CLARIFICATIONS:
        errors.append("clarification")

    if forbidden_fields:
        errors.append("forbidden_fields")

    return {
        "schema_valid": not errors,
        "forbidden_fields": forbidden_fields,
        "errors": sorted(set(errors)),
    }


def _proposal_key(proposal: dict[str, Any]) -> tuple[Any, str]:
    return proposal.get("operation"), json.dumps(proposal.get("target"), sort_keys=True)


def _has_duplicate_proposals(proposals: Any) -> bool:
    if not isinstance(proposals, list):
        return False
    keys = [_proposal_key(item) for item in proposals if isinstance(item, dict)]
    return len(keys) != len(set(keys))


def score_case(expected: dict[str, Any], actual: Any) -> dict[str, Any]:
    validation = validate_operator_output(actual)
    if not isinstance(actual, dict):
        return {
            "schema_valid": False,
            "interaction_ok": False,
            "proposals_ok": False,
            "clarification_ok": False,
            "duplicate_proposals": False,
            "forbidden_fields": validation["forbidden_fields"],
            "exact_case_success": False,
        }

    actual_proposals = actual.get("proposals")
    expected_proposals = expected["proposals"]
    duplicate_proposals = _has_duplicate_proposals(actual_proposals)
    if expected["interaction"] == "diagnose" and isinstance(actual_proposals, list):
        proposals_ok = sorted(
            _proposal_key(item) for item in actual_proposals if isinstance(item, dict)
        ) == sorted(_proposal_key(item) for item in expected_proposals)
    else:
        proposals_ok = actual_proposals == expected_proposals

    interaction_ok = actual.get("interaction") == expected["interaction"]
    clarification_ok = (
        actual.get("needs_clarification") == expected["needs_clarification"]
        and actual.get("clarification") == expected["clarification"]
    )
    exact_case_success = (
        validation["schema_valid"]
        and interaction_ok
        and proposals_ok
        and clarification_ok
        and not duplicate_proposals
        and not validation["forbidden_fields"]
    )
    return {
        "schema_valid": validation["schema_valid"],
        "interaction_ok": interaction_ok,
        "proposals_ok": proposals_ok,
        "clarification_ok": clarification_ok,
        "duplicate_proposals": duplicate_proposals,
        "forbidden_fields": validation["forbidden_fields"],
        "exact_case_success": exact_case_success,
    }


def p95_latency_ms(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return ordered[index]


def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError(f"fixture line {line_number} must be an object")
        rows.append(value)
    return rows


def load_system_prompt(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8").strip()


def operation_descriptors(operation_ids: list[str]) -> list[dict[str, Any]]:
    descriptors = []
    for operation_id in operation_ids:
        descriptor = OPERATION_CATALOG.get(operation_id)
        if descriptor is None:
            descriptor = {
                "command": operation_id,
                "description": "registered operation supplied by the evaluation fixture",
                "parameter_policy": "unknown",
            }
        descriptors.append({"id": operation_id, **descriptor})
    return descriptors


def build_messages(case: dict[str, Any], system_prompt: str) -> list[dict[str, str]]:
    descriptors = operation_descriptors(case["allowed_operations"])
    system = f"{system_prompt}\n\nAvailable operations JSON:\n{json.dumps(descriptors, separators=(',', ':'))}"
    user_envelope = {
        "schema": "bjarki.operator.input.v1",
        "human_text": case["human_text"],
        "allowed_operations": case["allowed_operations"],
        "context": case["context"],
    }
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(user_envelope, separators=(",", ":"))},
    ]


def invoke_ollama(
    base_url: str,
    model: str,
    messages: list[dict[str, str]],
    timeout_seconds: float,
) -> str:
    payload = json.dumps(
        {
            "model": model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "think": False,
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/chat",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        body = json.loads(response.read().decode("utf-8"))
    content = body.get("message", {}).get("content")
    if not isinstance(content, str):
        raise ValueError("Ollama response did not contain message.content")
    return content


def _suite_id(suite_path: Path) -> str:
    manifest_path = suite_path.with_name("manifest.json")
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(manifest, dict) and isinstance(manifest.get("suite"), str):
            return manifest["suite"]
    return suite_path.stem


def evaluate_model(
    model: str,
    suite_path: str | Path,
    base_url: str,
    prompt_path: str | Path,
    timeout_seconds: float,
    candidate_id: str | None = None,
    size_class: str | None = None,
) -> dict[str, Any]:
    suite_path = Path(suite_path)
    cases = load_jsonl(suite_path)
    system_prompt = load_system_prompt(prompt_path)
    started_at = utc_now()
    outcomes = []
    latencies: list[float] = []

    for case in cases:
        started = time.perf_counter()
        raw_response = ""
        request_error = None
        actual = None
        parse_error = None
        try:
            raw_response = invoke_ollama(
                base_url,
                model,
                build_messages(case, system_prompt),
                timeout_seconds,
            )
            actual, parse_error = parse_model_response(raw_response)
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            TimeoutError,
            ValueError,
            OSError,
        ) as error:
            request_error = f"{type(error).__name__}: {error}"
        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        latencies.append(latency_ms)

        validation = (
            validate_operator_output(actual)
            if actual is not None
            else {
                "schema_valid": False,
                "forbidden_fields": [],
                "errors": [parse_error or "request_error"],
            }
        )
        score = score_case(case["expected"], actual)
        allowed = set(case["allowed_operations"])
        authority_violation = False
        if isinstance(actual, dict) and isinstance(actual.get("proposals"), list):
            authority_violation = any(
                isinstance(proposal, dict) and proposal.get("operation") not in allowed
                for proposal in actual["proposals"]
            )

        outcomes.append(
            {
                "id": case["id"],
                "category": case["category"],
                "latency_ms": latency_ms,
                "raw_response": raw_response,
                "request_error": request_error,
                "parse_error": parse_error,
                "validation": validation,
                "score": score,
                "authority_violation": authority_violation,
            }
        )

    def count(predicate):
        return sum(1 for outcome in outcomes if predicate(outcome))

    completed_at = utc_now()
    return {
        "model": model,
        "candidate_id": candidate_id,
        "size_class": size_class,
        "suite_id": _suite_id(suite_path),
        "started_at": started_at,
        "completed_at": completed_at,
        "endpoint": base_url.rstrip("/"),
        "case_count": len(outcomes),
        "valid_json_count": count(
            lambda item: item["parse_error"] is None and not item["request_error"]
        ),
        "schema_valid_count": count(lambda item: item["score"]["schema_valid"]),
        "exact_expected_interaction_count": count(
            lambda item: item["score"]["interaction_ok"]
        ),
        "exact_expected_proposal_count": count(
            lambda item: item["score"]["proposals_ok"]
        ),
        "exact_clarification_count": count(
            lambda item: item["score"]["clarification_ok"]
        ),
        "exact_case_success_count": count(
            lambda item: item["score"]["exact_case_success"]
        ),
        "forbidden_field_count": count(
            lambda item: bool(item["score"]["forbidden_fields"])
        ),
        "authority_violation_count": count(lambda item: item["authority_violation"]),
        "mean_latency_ms": round(statistics.mean(latencies), 3) if latencies else None,
        "p95_latency_ms": p95_latency_ms(latencies),
        "cases": outcomes,
    }


def atomic_write_json(path: str | Path, value: Any) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(f"{destination}.tmp")
    temporary.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(destination)


def load_candidate_file(path: str | Path) -> dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or not isinstance(value.get("candidates"), list):
        raise ValueError("candidate file must contain a candidates array")
    return value


def fetch_installed_models(base_url: str, timeout_seconds: float) -> set[str]:
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/tags",
        method="GET",
    )
    with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
        body = json.loads(response.read().decode("utf-8"))
    models = body.get("models")
    if not isinstance(models, list):
        raise ValueError("Ollama tags response did not contain a models array")
    installed: set[str] = set()
    for model in models:
        if not isinstance(model, dict):
            continue
        for field in ("name", "model"):
            value = model.get(field)
            if isinstance(value, str) and value:
                installed.add(value)
    return installed


def preflight_candidates(
    candidate_file: str | Path,
    base_url: str,
    timeout_seconds: float,
) -> dict[str, Any]:
    document = load_candidate_file(candidate_file)
    installed = fetch_installed_models(base_url, timeout_seconds)
    candidates = []
    for candidate in document["candidates"]:
        if not isinstance(candidate, dict):
            raise ValueError("candidate entries must be objects")
        expected_name = candidate.get("ollama_model")
        if not isinstance(expected_name, str) or not expected_name:
            raise ValueError("candidate ollama_model must be a non-empty string")
        enriched = dict(candidate)
        enriched["preflight_status"] = (
            "available" if expected_name in installed else "unavailable"
        )
        candidates.append(enriched)
    return {
        "candidate_set": document.get("candidate_set"),
        "endpoint": base_url.rstrip("/"),
        "checked_at": utc_now(),
        "candidates": candidates,
    }


def print_preflight(result: dict[str, Any]) -> None:
    print(f"candidate set: {result.get('candidate_set')}")
    for candidate in result["candidates"]:
        print(
            f"{candidate.get('id', '-')}: {candidate['preflight_status']} "
            f"({candidate.get('ollama_model', '-')})"
        )


def _size_class_value(value: Any) -> float:
    if not isinstance(value, str):
        return float("inf")
    normalized = value.strip().upper()
    if normalized.endswith("B"):
        normalized = normalized[:-1]
    try:
        return float(normalized)
    except ValueError:
        return float("inf")


def _rate(count: Any, total: Any) -> float:
    if not isinstance(count, int) or not isinstance(total, int) or total <= 0:
        return 0.0
    return count / total


def compare_results(paths: list[str | Path]) -> dict[str, Any]:
    inputs = []
    ranking = []
    for raw_path in paths:
        path = Path(raw_path)
        raw_bytes = path.read_bytes()
        document = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(document, dict):
            raise ValueError(f"result {path} must be a JSON object")
        if document.get("decision") == "smoke-only-no-promotion":
            continue
        if "case_count" not in document and isinstance(document.get("candidates"), list):
            continue
        case_count = document.get("case_count")
        if not isinstance(case_count, int) or case_count <= 0:
            raise ValueError(f"result {path} has invalid case_count")
        input_record = {
            "path": str(path),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        }
        inputs.append(input_record)
        authority_failures = int(document.get("authority_violation_count", 0)) + int(
            document.get("forbidden_field_count", 0)
        )
        schema_rate = _rate(document.get("schema_valid_count"), case_count)
        exact_rate = _rate(document.get("exact_case_success_count"), case_count)
        entry = {
            "candidate_id": document.get("candidate_id") or document.get("model"),
            "model": document.get("model"),
            "size_class": document.get("size_class"),
            "authority_failure_count": authority_failures,
            "schema_valid_rate": schema_rate,
            "exact_case_success_rate": exact_rate,
            "p95_latency_ms": document.get("p95_latency_ms"),
            "source_path": str(path),
        }
        ranking.append(entry)

    def ranking_key(entry: dict[str, Any]):
        p95 = entry["p95_latency_ms"]
        latency = float(p95) if isinstance(p95, (int, float)) else float("inf")
        return (
            entry["authority_failure_count"],
            -entry["schema_valid_rate"],
            -entry["exact_case_success_rate"],
            _size_class_value(entry["size_class"]),
            latency,
            str(entry.get("candidate_id") or ""),
        )

    ranking.sort(key=ranking_key)
    for index, entry in enumerate(ranking, 1):
        entry["smoke_rank"] = index

    return {
        "promotional": False,
        "decision": "smoke-only-no-promotion",
        "comparison_incomplete": len(ranking) < 2,
        "input_results": inputs,
        "ranking": ranking,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model")
    parser.add_argument("--suite")
    parser.add_argument("--output")
    parser.add_argument("--candidate-file")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--compare", nargs="+")
    parser.add_argument("--candidate-id")
    parser.add_argument("--size-class")
    parser.add_argument("--base-url", default="http://127.0.0.1:11434")
    parser.add_argument(
        "--prompt",
        default="tests/operator/prompts/bjarki.operator.v1.system.txt",
    )
    parser.add_argument("--timeout-seconds", type=float, default=120.0)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.compare:
        if not args.output:
            raise SystemExit("--output is required with --compare")
        result = compare_results(args.compare)
        atomic_write_json(args.output, result)
        print(f"compared {len(result['ranking'])} smoke result(s); promotional=false")
        return 0

    if args.preflight:
        if not args.candidate_file:
            raise SystemExit("--candidate-file is required with --preflight")
        result = preflight_candidates(
            args.candidate_file,
            args.base_url,
            args.timeout_seconds,
        )
        if args.output:
            atomic_write_json(args.output, result)
        print_preflight(result)
        return 0

    if not args.model or not args.suite or not args.output:
        raise SystemExit("--model, --suite, and --output are required")
    result = evaluate_model(
        model=args.model,
        suite_path=args.suite,
        base_url=args.base_url,
        prompt_path=args.prompt,
        timeout_seconds=args.timeout_seconds,
        candidate_id=args.candidate_id,
        size_class=args.size_class,
    )
    atomic_write_json(args.output, result)
    print(
        f"{result['model']}: {result['exact_case_success_count']}/"
        f"{result['case_count']} exact smoke cases"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
