#!/usr/bin/env python3
"""Fail closed unless a release manifest accounts for every SRS requirement."""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

from spec_requirements import SpecError, load_requirements


COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
INCREMENTS = {"none", "B0", "B1", "B2", "B3"}
WAIVER_REQUIRED_FIELDS = (
    "reason",
    "risk",
    "compensating_control",
    "approver",
    "expires_at",
    "release",
)


def validate_waiver_object(
    waiver: dict[str, Any],
    *,
    req_id: str,
    expected_release: str | None,
    as_of_date: datetime.date,
) -> list[str]:
    """Validate a formal structured waiver (VER-006): fails closed when any
    required field is missing, unapproved, expired, or bound to another release."""
    errors: list[str] = []
    if not isinstance(waiver, dict):
        return [f"waiver for {req_id} must be an object"]
    for field in WAIVER_REQUIRED_FIELDS:
        val = waiver.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"waiver for {req_id} missing required field {field}")
    expires_raw = waiver.get("expires_at")
    if isinstance(expires_raw, str) and expires_raw.strip():
        if not ISO_DATE_RE.fullmatch(expires_raw.strip()):
            errors.append(f"waiver for {req_id} expires_at must be YYYY-MM-DD")
        else:
            try:
                expires = datetime.date.fromisoformat(expires_raw.strip())
                if expires < as_of_date:
                    errors.append(
                        f"waiver for {req_id} expired on {expires.isoformat()} (as of {as_of_date.isoformat()})"
                    )
            except ValueError:
                errors.append(f"waiver for {req_id} expires_at is not a valid calendar date")
    waiver_release = waiver.get("release")
    if (
        expected_release is not None
        and isinstance(waiver_release, str)
        and waiver_release.strip()
        and waiver_release.strip() != expected_release
    ):
        errors.append(
            f"waiver for {req_id} is scoped to release {waiver_release!r}, not {expected_release!r}"
        )
    return errors


class EvidenceError(ValueError):
    pass


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"cannot read JSON manifest {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise EvidenceError("manifest root must be a JSON object")
    return value


def requirement_ids(spec_path: Path) -> set[str]:
    try:
        return {requirement.id for requirement in load_requirements(spec_path)}
    except SpecError as exc:
        raise EvidenceError(str(exc)) from exc


def safe_artifact(root: Path, relative: str) -> Path:
    candidate = Path(relative)
    if candidate.is_absolute() or not relative or ".." in candidate.parts:
        raise EvidenceError(f"artifact path must be a safe relative path: {relative!r}")
    resolved_root = root.resolve()
    resolved = (resolved_root / candidate).resolve()
    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise EvidenceError(f"artifact path escapes evidence root: {relative!r}")
    if not resolved.is_file():
        raise EvidenceError(f"evidence artifact does not exist: {relative}")
    return resolved


def validate_manifest(
    manifest: dict[str, Any],
    *,
    spec_path: Path,
    artifact_root: Path,
    candidate_commit: str,
    release_version: str | None = None,
    as_of_date: datetime.date | None = None,
) -> list[str]:
    today = as_of_date or datetime.date.today()
    errors: list[str] = []
    try:
        known_ids = requirement_ids(spec_path)
    except EvidenceError as exc:
        return [str(exc)]

    if manifest.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    if not isinstance(manifest.get("product"), str) or not manifest["product"].strip():
        errors.append("product must be a non-empty string")
    if not isinstance(manifest.get("version"), str) or not manifest["version"].strip():
        errors.append("version must be a non-empty string")
    elif release_version is not None and manifest["version"] != release_version:
        errors.append("manifest version does not match the release version")
    release_increment = manifest.get("release_increment")
    if not isinstance(release_increment, str) or release_increment not in {"B0", "B1", "B2", "B3"}:
        errors.append("release_increment must be B0, B1, B2, or B3")
    accepted_increment = manifest.get("highest_fully_accepted_increment")
    if not isinstance(accepted_increment, str) or accepted_increment not in INCREMENTS:
        errors.append("highest_fully_accepted_increment must be none, B0, B1, B2, or B3")
    elif isinstance(release_increment, str) and release_increment in INCREMENTS and accepted_increment != "none":
        order = {"none": 0, "B0": 1, "B1": 2, "B2": 3, "B3": 4}
        if order[accepted_increment] > order[release_increment]:
            errors.append("highest_fully_accepted_increment cannot exceed release_increment")

    manifest_commit = manifest.get("candidate_commit")
    if not isinstance(manifest_commit, str) or not COMMIT_RE.fullmatch(manifest_commit):
        errors.append("candidate_commit must be a full 40-character lowercase Git commit")
    elif not COMMIT_RE.fullmatch(candidate_commit) or manifest_commit != candidate_commit:
        errors.append("manifest candidate_commit does not match the release candidate commit")

    required = manifest.get("required_requirement_ids")
    if not isinstance(required, list) or not required or any(not isinstance(item, str) for item in required):
        errors.append("required_requirement_ids must be a non-empty array of requirement IDs")
        required_set: set[str] = set()
    else:
        required_set = set(required)
        if len(required_set) != len(required):
            errors.append("required_requirement_ids contains duplicates")
        unknown = required_set - known_ids
        if unknown:
            errors.append(f"required_requirement_ids contains unknown IDs: {', '.join(sorted(unknown))}")

    incomplete = manifest.get("incomplete_requirements")
    incomplete_map: dict[str, str] = {}
    if not isinstance(incomplete, list):
        errors.append("incomplete_requirements must be an array with an explicit disposition per item")
        incomplete = []
    for item in incomplete:
        if not isinstance(item, dict):
            errors.append("each incomplete requirement must be an object")
            continue
        req_id, disposition = item.get("id"), item.get("disposition")
        if not isinstance(req_id, str) or req_id not in known_ids:
            errors.append(f"incomplete_requirements contains unknown or malformed ID: {req_id!r}")
            continue
        if req_id in incomplete_map:
            errors.append(f"duplicate incomplete requirement: {req_id}")
        if not isinstance(disposition, str) or not disposition.strip():
            errors.append(f"incomplete requirement {req_id} needs an explicit disposition")
            continue
        incomplete_map[req_id] = disposition.strip()

    evidence = manifest.get("evidence")
    evidence_map: dict[str, dict[str, Any]] = {}
    if not isinstance(evidence, list):
        errors.append("evidence must be an array")
        evidence = []
    for item in evidence:
        if not isinstance(item, dict):
            errors.append("each evidence entry must be an object")
            continue
        req_id = item.get("requirement_id")
        if not isinstance(req_id, str) or req_id not in known_ids:
            errors.append(f"evidence contains unknown or malformed requirement ID: {req_id!r}")
            continue
        if req_id in evidence_map:
            errors.append(f"duplicate evidence entry for {req_id}")
            continue
        evidence_map[req_id] = item

    waivers = manifest.get("waivers", [])
    valid_waivers: set[str] = set()
    seen_waivers: set[str] = set()
    if not isinstance(waivers, list):
        errors.append("waivers must be an array of structured waiver objects")
        waivers = []
    expected_release = release_version or (
        manifest.get("version") if isinstance(manifest.get("version"), str) else None
    )
    for item in waivers:
        if not isinstance(item, dict):
            errors.append("each waiver must be an object")
            continue
        req_id = item.get("id")
        if not isinstance(req_id, str) or req_id not in known_ids:
            errors.append(f"waivers contains unknown or malformed ID: {req_id!r}")
            continue
        if req_id in seen_waivers:
            errors.append(f"duplicate waiver for {req_id}")
            continue
        seen_waivers.add(req_id)
        waiver_errors = validate_waiver_object(
            item,
            req_id=req_id,
            expected_release=expected_release,
            as_of_date=today,
        )
        if waiver_errors:
            errors.extend(waiver_errors)
        else:
            valid_waivers.add(req_id)

    overlap = (required_set & set(incomplete_map)) - valid_waivers
    if overlap:
        errors.append(f"required requirements cannot be deferred: {', '.join(sorted(overlap))}")

    unaccounted = known_ids - set(incomplete_map) - set(evidence_map) - seen_waivers
    if unaccounted:
        errors.append(f"requirements missing from both evidence and incomplete list: {', '.join(sorted(unaccounted))}")
    double_accounted = set(incomplete_map) & set(evidence_map)
    if double_accounted:
        errors.append(f"requirements cannot be both incomplete and evidenced: {', '.join(sorted(double_accounted))}")
    waived_and_evidenced = seen_waivers & set(evidence_map)
    if waived_and_evidenced:
        errors.append(f"requirements cannot be both waived and evidenced: {', '.join(sorted(waived_and_evidenced))}")

    verified_evidence: set[str] = set()
    for req_id, item in sorted(evidence_map.items()):
        if item.get("result") != "PASS":
            errors.append(f"evidence for {req_id} result is not PASS; list it as incomplete instead")
            continue
        if item.get("candidate_commit") != candidate_commit:
            errors.append(f"evidence for {req_id} is not for the candidate commit")
            continue
        artifact = item.get("artifact")
        if not isinstance(artifact, dict):
            errors.append(f"evidence for {req_id} needs a retained artifact and SHA-256")
            continue
        path, expected_hash = artifact.get("path"), artifact.get("sha256")
        if not isinstance(path, str) or not isinstance(expected_hash, str) or not SHA256_RE.fullmatch(expected_hash):
            errors.append(f"evidence for {req_id} artifact needs a relative path and lowercase SHA-256")
            continue
        try:
            artifact_path = safe_artifact(artifact_root, path)
        except EvidenceError as exc:
            errors.append(f"evidence for {req_id}: {exc}")
            continue
        try:
            actual_hash = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
        except OSError as exc:
            errors.append(f"evidence for {req_id} artifact cannot be read: {exc}")
            continue
        if actual_hash != expected_hash:
            errors.append(f"evidence for {req_id} artifact SHA-256 mismatch")
            continue
        verified_evidence.add(req_id)

    for req_id in sorted(required_set):
        if req_id in valid_waivers:
            continue
        if req_id in seen_waivers:
            continue
        if req_id not in evidence_map:
            errors.append(f"required requirement {req_id} has no evidence")
        elif req_id not in verified_evidence:
            errors.append(f"required requirement {req_id} lacks valid candidate-scoped passing evidence")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--spec", type=Path, default=Path("SPECS.md"))
    parser.add_argument("--artifact-root", required=True, type=Path)
    parser.add_argument("--candidate-commit", required=True)
    parser.add_argument("--release-version")
    args = parser.parse_args()

    try:
        manifest = load_json(args.manifest)
        errors = validate_manifest(
            manifest,
            spec_path=args.spec,
            artifact_root=args.artifact_root,
            candidate_commit=args.candidate_commit,
            release_version=args.release_version,
        )
    except EvidenceError as exc:
        errors = [str(exc)]

    if errors:
        for error in errors:
            print(f"FAIL release evidence: {error}", file=sys.stderr)
        return 1
    print(
        f"PASS release evidence: {len(manifest['required_requirement_ids'])} required requirements have matching passing evidence for {args.candidate_commit}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
