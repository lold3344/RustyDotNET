#!/usr/bin/env python3
"""Compare an external vendored RustyDotNET source tree with this checkout."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


EXCLUDED = {"target", ".git"}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_files(root: Path) -> dict[str, str]:
    files: dict[str, str] = {}
    for directory in ("src",):
        for path in sorted((root / directory).rglob("*")):
            if path.is_file() and not (set(path.parts) & EXCLUDED):
                files[path.relative_to(root).as_posix()] = digest(path)
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("embedded_root", type=Path, help="external vendored crate root")
    args = parser.parse_args()
    canonical_root = Path(__file__).resolve().parents[1]
    embedded_root = args.embedded_root.resolve()
    if not embedded_root.is_dir():
        parser.error(f"embedded crate directory does not exist: {embedded_root}")

    canonical = source_files(canonical_root)
    embedded = source_files(embedded_root)
    missing = sorted(canonical.keys() - embedded.keys())
    added = sorted(embedded.keys() - canonical.keys())
    changed = sorted(path for path in canonical.keys() & embedded.keys() if canonical[path] != embedded[path])
    result = {
        "canonical_revision": "see `rustydotnet version --json`",
        "canonical_source": str(canonical_root),
        "embedded_source": str(embedded_root),
        "identical": not (missing or added or changed),
        "missing_in_embedded": missing,
        "extra_in_embedded": added,
        "changed": changed,
    }
    print(json.dumps(result, indent=2))
    return 0 if result["identical"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
