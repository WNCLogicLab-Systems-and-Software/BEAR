#!/usr/bin/env python3
"""Copy only the explicitly reviewed ancillary package inputs; never build."""
from __future__ import annotations

import argparse
import csv
import shutil
from pathlib import Path, PurePosixPath


def relative_file(root: Path, value: str) -> Path:
    parts = PurePosixPath(value)
    if (
        not value
        or parts.is_absolute()
        or any(part in ("", ".", "..") for part in value.split("/"))
        or "\\" in value
    ):
        raise ValueError(f"Unsafe package manifest path: {value!r}")
    path = root
    for part in parts.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(f"Symlink in package manifest path: {value!r}")
    return path


def stage(source: Path, destination: Path, manifest: Path) -> list[str]:
    source = source.resolve()
    if destination.is_symlink():
        raise ValueError("Package destination is a symlink")
    destination = destination.absolute()
    copies: list[tuple[Path, Path]] = []
    destinations: set[str] = set()
    with manifest.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != ["source", "destination"]:
            raise ValueError("Unexpected package manifest columns")
        for row in reader:
            if set(row) != {"source", "destination"} or None in row.values():
                raise ValueError("Malformed package manifest row")
            src = relative_file(source, row["source"])
            dst = relative_file(destination, row["destination"])
            if not src.is_file() or dst.exists():
                raise ValueError(f"Missing source or existing destination: {row}")
            if row["destination"] in destinations:
                raise ValueError(f"Duplicate package destination: {row['destination']}")
            destinations.add(row["destination"])
            copies.append((src, dst))
    if not copies:
        raise ValueError("Empty package manifest")
    # Validate the complete manifest before making any package copy.
    for src, dst in copies:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return sorted(destinations)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    files = stage(args.source, args.destination, args.manifest)
    print(f"Staged {len(files)} explicitly listed ancillary package inputs")


if __name__ == "__main__":
    main()
