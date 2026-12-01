#!/usr/bin/env python3
"""Run a unittest discovery group without treating empty discovery as success."""
from __future__ import annotations

import argparse
import sys
import unittest
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("pattern")
    args = parser.parse_args(argv)
    if not args.directory.is_dir():
        print(f"Test directory unavailable: {args.directory}", file=sys.stderr)
        return 2

    loader = unittest.TestLoader()
    try:
        suite = loader.discover(str(args.directory.resolve()), pattern=args.pattern)
    except (ImportError, OSError) as exc:
        print(f"Test discovery failed: {exc}", file=sys.stderr)
        return 2
    if not suite.countTestCases():
        print("No tests discovered; refusing a passing gate.", file=sys.stderr)
        return 2
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        return 1
    if result.testsRun <= len(result.skipped):
        print("No non-skipped tests ran; refusing a passing gate.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
