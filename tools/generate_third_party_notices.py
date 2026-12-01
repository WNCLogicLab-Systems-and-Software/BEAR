#!/usr/bin/env python3
"""Generate THIRD_PARTY_NOTICES.md from the resolved offline Cargo dependency graph."""

from __future__ import annotations

import argparse
import glob
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT_PKG_NAME = "bear-runtime"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"


def load_cargo_metadata(manifest_path: Path) -> dict[str, Any]:
    out = subprocess.check_output(
        [
            "cargo",
            "metadata",
            "--manifest-path",
            str(manifest_path),
            "--filter-platform",
            TARGET_TRIPLE,
            "--format-version",
            "1",
            "--locked",
            "--offline",
        ],
        text=True,
    )
    return json.loads(out)


def find_files(pkg_dir: Path, patterns: tuple[str, ...]) -> list[Path]:
    found: list[Path] = []
    for pat in patterns:
        for match in sorted(glob.glob(str(pkg_dir / pat))):
            p = Path(match)
            if p.is_file() and p not in found:
                found.append(p)
    return found


def extract_copyright_summary(pkg_dir: Path, fallback_authors: list[str]) -> str:
    lines_seen: list[str] = []
    for path in find_files(pkg_dir, ("COPYRIGHT*", "NOTICE*", "LICENSE*", "COPYING*")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for raw in text.splitlines()[:40]:
            s = raw.strip()
            if s.startswith(("Copyright", "©", "(c)")):
                cleaned = " ".join(s.split())
                if cleaned not in lines_seen:
                    lines_seen.append(cleaned)
                if len(lines_seen) >= 2:
                    break
        if lines_seen:
            break
    if lines_seen:
        joined = "; ".join(lines_seen)
        if len(joined) > 120:
            joined = joined[:117] + "..."
        return joined.replace("|", "\\|")
    if fallback_authors:
        joined = ", ".join(a.replace("<", "&lt;").replace(">", "&gt;") for a in fallback_authors[:2])
        return joined.replace("|", "\\|")
    return "See upstream repository"


def pick_canonical_license_text(packages: list[dict[str, Any]], pkg_name: str, file_glob: str) -> str:
    for pkg in packages:
        if pkg["name"] == pkg_name:
            pkg_dir = Path(pkg["manifest_path"]).parent
            for candidate in sorted(pkg_dir.glob(file_glob)):
                if candidate.is_file():
                    return candidate.read_text(encoding="utf-8", errors="replace").strip()
    raise RuntimeError(f"Unable to locate {file_glob} in resolved crate '{pkg_name}'")


def supplemental_notice_markdown(repo_root: Path) -> str:
    legal = repo_root / "docs/legal/dependencies"
    evidence = json.loads((legal / "dependency-license-evidence.json").read_text(encoding="utf-8"))
    lines = ["## Supplemental Full-Lock Upstream Notices", "",
             "Preserve these complete upstream terms; this is not legal clearance.", ""]
    for component in evidence["components"]:
        for item in component["license_files"]:
            if not item.get("supplemental_review"):
                continue
            path = legal / item["file"]
            if not path.resolve().is_relative_to(legal.resolve()):
                raise ValueError("Supplemental notice path escapes legal inventory")
            lines.extend([f"### {component['name']} {component['version']} ({path.name})", "",
                          "```text", path.read_text(encoding="utf-8").rstrip(), "```", ""])
    return "\n".join(lines).rstrip() + "\n"


def generate_markdown(repo_root: Path) -> str:
    manifest_path = repo_root / "crates" / "bear-runtime" / "Cargo.toml"
    meta = load_cargo_metadata(manifest_path)

    pkgs_by_id = {p["id"]: p for p in meta["packages"]}
    root_pkg = next(p for p in meta["packages"] if p["name"] == ROOT_PKG_NAME)
    resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root_node = resolve_nodes[root_pkg["id"]]

    req_by_name = {d["name"]: d["req"] for d in root_pkg["dependencies"]}

    # Direct dependencies from the resolved dependency graph (resolve.nodes), NOT version collisions
    direct_deps: list[tuple[str, str, str, str, str]] = []
    for dep in sorted(root_node["deps"], key=lambda d: d["name"]):
        pkg = pkgs_by_id[dep["pkg"]]
        name = pkg["name"]
        req = req_by_name.get(name, "*")
        version = pkg["version"]
        lic = pkg.get("license") or pkg.get("license_file") or "UNKNOWN"
        repo = pkg.get("repository") or "N/A"
        direct_deps.append((name, req, version, lic, repo))

    third_party = sorted(
        (p for p in meta["packages"] if p["name"] != ROOT_PKG_NAME),
        key=lambda p: (p["name"].lower(), p["version"]),
    )

    lines: list[str] = []
    lines.append("# Third-Party Notices and Dependency License Inventory")
    lines.append("")
    lines.append(
        f"This file documents the resolved third-party Rust crate dependencies for `{ROOT_PKG_NAME}` (`bear`) on `{TARGET_TRIPLE}` generated deterministically from `Cargo.lock` via `cargo metadata`."
    )
    lines.append("")
    lines.append("## Repository License Notice")
    lines.append("")
    lines.append(
        "Project-owned B.E.A.R. material is licensed under PolyForm-Noncommercial-1.0.0 (see LICENSE and NOTICE). Third-party dependencies retain their applicable upstream terms; this inventory does not replace them."
    )
    lines.append("")
    lines.append(f"## Direct Dependencies (Resolved Graph — {len(direct_deps)} crates)")
    lines.append("")
    lines.append("| Crate | Manifest Req | Resolved Version | SPDX License | Repository |")
    lines.append("|---|---|---|---|---|")
    for name, req, version, lic, repo in direct_deps:
        lines.append(f"| `{name}` | `{req}` | `{version}` | `{lic}` | {repo} |")
    lines.append("")
    lines.append(
        f"*(Note: Transitive dependencies may pull a second semver-incompatible version of a crate; for example, direct dependency `sha2` resolves to `0.10.9`, while transitive cryptographic dependencies pull `sha2 0.11.0`.)*"
    )
    lines.append("")
    lines.append(f"## Complete Resolved Third-Party Crate Inventory ({len(third_party)} crates)")
    lines.append("")
    lines.append("| Crate | Version | SPDX License | Copyright / Author Summary | Repository |")
    lines.append("|---|---|---|---|---|")
    for pkg in third_party:
        pkg_dir = Path(pkg["manifest_path"]).parent
        lic = pkg.get("license") or pkg.get("license_file") or "UNKNOWN"
        repo = pkg.get("repository") or "N/A"
        copyright_summary = extract_copyright_summary(pkg_dir, pkg.get("authors") or [])
        lines.append(
            f"| `{pkg['name']}` | `{pkg['version']}` | `{lic}` | {copyright_summary} | {repo} |"
        )
    lines.append("")
    lines.append("## Upstream Copyright & Notice Files Preserved for Redistribution")
    lines.append("")
    lines.append(
        "The following copyright notices and attribution files were extracted verbatim from resolved crates carrying explicit `COPYRIGHT`, `NOTICE`, BSD-3-Clause, or Unicode-3.0 notices in the locked Cargo registry:"
    )
    lines.append("")

    notice_blocks: list[tuple[str, str]] = []
    seen_texts: set[str] = set()
    for pkg in third_party:
        pkg_dir = Path(pkg["manifest_path"]).parent
        lic = pkg.get("license") or ""
        explicit_files = find_files(pkg_dir, ("COPYRIGHT*", "NOTICE*"))
        bsd_files = (
            find_files(pkg_dir, ("LICENSE*", "COPYING*"))
            if ("BSD" in lic or "Unicode" in lic or "Unlicense" in lic)
            else []
        )
        for fpath in explicit_files + bsd_files:
            text = fpath.read_text(encoding="utf-8", errors="replace").strip()
            if not text or text in seen_texts:
                continue
            # Preserve attribution/notice files and shorter per-crate BSD/COPYRIGHT notices without duplicating huge identical Apache-2.0/Unicode boilerplate across siblings
            if fpath.name.startswith(("COPYRIGHT", "NOTICE")) or "BSD" in lic or len(text) < 4500:
                seen_texts.add(text)
                notice_blocks.append((f"{pkg['name']} {pkg['version']} ({fpath.name})", text))

    for title, text in notice_blocks:
        lines.append(f"### {title}")
        lines.append("")
        lines.append("```text")
        lines.append(text)
        lines.append("```")
        lines.append("")

    lines.append("## Canonical Upstream License Texts")
    lines.append("")
    canonical_specs = [
        ("Apache License 2.0 (`Apache-2.0`)", "serde", "LICENSE-APACHE*"),
        ("MIT License (`MIT`)", "serde", "LICENSE-MIT*"),
        ("BSD 3-Clause License (`BSD-3-Clause`)", "ed25519-dalek", "LICENSE*"),
        ("Unicode License v3 (`Unicode-3.0`)", "icu_collections", "LICENSE*"),
        (
            "Apache License 2.0 with LLVM Exception (`Apache-2.0 WITH LLVM-exception`)",
            "linux-raw-sys",
            "LICENSE-Apache-2.0_WITH_LLVM-exception*",
        ),
        ("The Unlicense (`Unlicense`)", "equivalent", "LICENSE-APACHE*"),
    ]
    for heading, pkg_name, pat in canonical_specs:
        # Handle Unlicense separately if present, falling back to searching by license string
        if pkg_name == "equivalent":
            unlic_pkg = next(
                (p for p in third_party if "Unlicense" in (p.get("license") or "")),
                None,
            )
            if unlic_pkg is None:
                continue
            pkg_dir = Path(unlic_pkg["manifest_path"]).parent
            unlic_files = find_files(pkg_dir, ("UNLICENSE*", "LICENSE-UNLICENSE*", "COPYING*"))
            if not unlic_files:
                continue
            text = unlic_files[0].read_text(encoding="utf-8", errors="replace").strip()
        else:
            text = pick_canonical_license_text(third_party, pkg_name, pat)
        lines.append(f"### {heading}")
        lines.append("")
        lines.append("```text")
        lines.append(text)
        lines.append("```")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n\n" + supplemental_notice_markdown(repo_root)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate accurate THIRD_PARTY_NOTICES.md")
    parser.add_argument(
        "--output",
        default="THIRD_PARTY_NOTICES.md",
        help="Output markdown path (relative to repo root or absolute)",
    )
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[1]
    out_path = Path(args.output)
    if not out_path.is_absolute():
        out_path = repo_root / out_path
    content = generate_markdown(repo_root)
    out_path.write_text(content, encoding="utf-8")
    print(f"Generated {out_path} ({len(content)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
