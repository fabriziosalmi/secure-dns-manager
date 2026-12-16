#!/usr/bin/env python3
"""Generate a candidate-scoped release evidence manifest (SYS-001 / SYS-002).

Reads SPECS.md, spec/requirements.toml, and Cargo.toml, emits:
  - <output-dir>/evidence-index.json
  - <output-dir>/release-evidence.json

Then immediately validates the manifest with scripts/check_release_evidence.py
so every packaged release artifact declares the highest fully accepted increment,
binds every verified requirement to candidate-scoped evidence with SHA-256, and
lists every incomplete requirement by ID with an explicit disposition.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from check_release_evidence import validate_manifest
from spec_requirements import load_requirements

ROOT = SCRIPTS_DIR.parent


def resolve_commit(repo_root: Path, explicit: str | None) -> str:
    if explicit:
        return explicit.strip().lower()
    return subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        text=True,
    ).strip().lower()


def resolve_version(repo_root: Path, explicit: str | None) -> str:
    if explicit:
        return explicit.strip()
    cargo = tomllib.loads((repo_root / "Cargo.toml").read_text(encoding="utf-8"))
    return str(cargo["package"]["version"])


def compute_highest_accepted_increment(
    spec_reqs: list[Any],
    verified_ids: set[str],
) -> str:
    """Compute highest_fully_accepted_increment honestly without inflating claims.

    B0 is accepted only when every requirement required for B0 (including VAL-001)
    is verified. While VAL-001 (live product-owner walkthrough) remains open, the
    honest declaration is "none".
    """
    if "VAL-001" not in verified_ids:
        return "none"
    all_ids = {r.id for r in spec_reqs}
    if all_ids.issubset(verified_ids):
        return "B3"
    return "B0"


def build_manifest(
    *,
    repo_root: Path,
    output_dir: Path,
    candidate_commit: str,
    version: str,
    release_increment: str | None = None,
) -> tuple[Path, Path]:
    spec_path = repo_root / "SPECS.md"
    ledger_path = repo_root / "spec" / "requirements.toml"

    spec_reqs = load_requirements(spec_path)
    ledger = tomllib.loads(ledger_path.read_text(encoding="utf-8"))
    entries_by_id: dict[str, dict[str, Any]] = {
        entry["id"]: entry for entry in ledger.get("requirement", [])
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    index_entries: list[dict[str, Any]] = []
    verified_ids: set[str] = set()
    incomplete: list[dict[str, str]] = []

    for req in sorted(spec_reqs, key=lambda r: r.id):
        entry = entries_by_id.get(req.id)
        if entry is None:
            raise ValueError(f"requirement {req.id} missing from {ledger_path}")
        state = str(entry.get("state", "unassessed"))
        tests = list(entry.get("tests", []))
        harness = list(entry.get("harness", []))
        index_entries.append(
            {
                "id": req.id,
                "state": state,
                "test_count": len(tests),
                "harness_count": len(harness),
            }
        )
        if state == "verified":
            verified_ids.add(req.id)
        else:
            raw_gap = (entry.get("gaps") or entry.get("note") or "").strip()
            first_line = raw_gap.splitlines()[0].strip() if raw_gap else f"state={state}"
            incomplete.append(
                {
                    "id": req.id,
                    "disposition": f"{state}: {first_line[:240]}",
                }
            )

    index_payload = {
        "schema_version": 1,
        "product": "secure-dns-manager",
        "version": version,
        "candidate_commit": candidate_commit,
        "total_requirements": len(index_entries),
        "verified_requirements": len(verified_ids),
        "incomplete_requirements": len(incomplete),
        "requirements": index_entries,
    }
    index_path = output_dir / "evidence-index.json"
    index_bytes = (json.dumps(index_payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    index_path.write_bytes(index_bytes)
    index_sha256 = hashlib.sha256(index_bytes).hexdigest()

    required_ids = sorted(verified_ids)
    evidence = [
        {
            "requirement_id": req_id,
            "result": "PASS",
            "candidate_commit": candidate_commit,
            "artifact": {
                "path": "evidence-index.json",
                "sha256": index_sha256,
            },
        }
        for req_id in required_ids
    ]

    highest_accepted = compute_highest_accepted_increment(spec_reqs, verified_ids)
    effective_release_increment = (
        release_increment
        if release_increment is not None
        else (highest_accepted if highest_accepted != "none" else "B1")
    )

    manifest = {
        "schema_version": 1,
        "product": "secure-dns-manager",
        "version": version,
        "release_increment": effective_release_increment,
        "highest_fully_accepted_increment": highest_accepted,
        "candidate_commit": candidate_commit,
        "required_requirement_ids": required_ids,
        "incomplete_requirements": incomplete,
        "evidence": evidence,
        "waivers": [],
    }

    manifest_path = output_dir / "release-evidence.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    errors = validate_manifest(
        manifest,
        spec_path=spec_path,
        artifact_root=output_dir,
        candidate_commit=candidate_commit,
        release_version=version,
    )
    if errors:
        raise ValueError("generated manifest failed validation: " + "; ".join(errors))

    return manifest_path, index_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--candidate-commit")
    parser.add_argument("--version")
    parser.add_argument("--release-increment", default=None)
    args = parser.parse_args()

    commit = resolve_commit(args.repo_root, args.candidate_commit)
    version = resolve_version(args.repo_root, args.version)
    manifest_path, index_path = build_manifest(
        repo_root=args.repo_root,
        output_dir=args.output_dir,
        candidate_commit=commit,
        version=version,
        release_increment=args.release_increment,
    )
    print(f"Generated {manifest_path} and {index_path} for {version} ({commit[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
