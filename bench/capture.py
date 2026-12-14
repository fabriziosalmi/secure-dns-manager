#!/usr/bin/env python3
"""Capture provenance for a completed DNS benchmark run.

This records evidence; it does not run a benchmark or make performance claims.
Keep each run in a new directory so raw output is immutable and reviewable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def command(*args: str, cwd: Path) -> str:
    result = subprocess.run(args, cwd=cwd, check=True, text=True, capture_output=True)
    return result.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="tested server binary")
    parser.add_argument("--config", type=Path, required=True, help="server configuration")
    parser.add_argument("--workload", type=Path, required=True, help="benchmark workload input")
    parser.add_argument("--output", type=Path, required=True, help="raw benchmark output")
    parser.add_argument("--run-dir", type=Path, required=True, help="new directory for archived evidence")
    parser.add_argument("--command", required=True, help="exact benchmark command and arguments")
    parser.add_argument("--environment", action="append", default=[], metavar="NAME=VALUE",
                        help="additional non-secret benchmark setting; repeat as needed")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="capture a dirty checkout, explicitly marked non-release-grade")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parents[1]
    paths = {"binary": args.binary.resolve(), "config": args.config.resolve(),
             "workload": args.workload.resolve(), "output": args.output.resolve()}
    for label, path in paths.items():
        if not path.is_file():
            parser.error(f"{label} is not a readable file: {path}")
    run_dir = args.run_dir.resolve()
    if run_dir.exists():
        parser.error(f"run directory already exists: {run_dir}")

    dirty = bool(command("git", "status", "--porcelain", cwd=repo))
    if dirty and not args.allow_dirty:
        parser.error("source checkout is dirty; commit changes or pass --allow-dirty")

    extra_environment: dict[str, str] = {}
    allowed_environment = {"clients", "duration", "threads", "qps_cap", "warmup", "repetitions"}
    for item in args.environment:
        name, separator, value = item.partition("=")
        if not separator or not name or name in extra_environment:
            parser.error(f"invalid or duplicate --environment value: {item!r}")
        if name.lower() not in allowed_environment:
            parser.error(f"environment name is not in the non-secret benchmark allowlist: {name}")
        extra_environment[name] = value

    run_dir.mkdir(parents=True)
    shutil.copy2(paths["output"], run_dir / "raw-output.txt")
    cargo_lock = repo / "Cargo.lock"
    manifest = {
        "schema_version": 1,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "source": {
            "git_commit": command("git", "rev-parse", "HEAD", cwd=repo),
            "git_dirty": dirty,
            "release_grade_source": not dirty,
            "cargo_lock_sha256": sha256(cargo_lock) if cargo_lock.is_file() else None,
        },
        "artifacts": {
            key: {"path": str(path), "sha256": sha256(path), "size_bytes": path.stat().st_size}
            for key, path in paths.items()
        },
        "benchmark": {
            "command": args.command,
            "environment": extra_environment,
            "raw_output_archive": "raw-output.txt",
            "raw_output_archive_sha256": sha256(run_dir / "raw-output.txt"),
        },
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "python": platform.python_version(),
            "rustc": shutil.which("rustc") and command("rustc", "--version", cwd=repo),
        },
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"Evidence captured: {run_dir}")
    print(f"Source: {manifest['source']['git_commit']} (dirty={dirty})")
    print(f"Binary SHA-256: {manifest['artifacts']['binary']['sha256']}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"capture failed: {error}", file=sys.stderr)
        raise SystemExit(1)
