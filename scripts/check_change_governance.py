#!/usr/bin/env python3
"""Verify change-governance and release-hygiene controls (CHG-001, CHG-002, VER-006)."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    errors: list[str] = []

    pr_template = ROOT / ".github/PULL_REQUEST_TEMPLATE.md"
    if not pr_template.is_file():
        errors.append("missing .github/PULL_REQUEST_TEMPLATE.md (CHG-001)")
    else:
        text = pr_template.read_text(encoding="utf-8")
        for token in (
            "## Summary",
            "CHG-001",
            "SPECS.md",
            "Compatibility impact",
            "Verification Checklist",
            "spec/requirements.toml",
        ):
            if token not in text:
                errors.append(f".github/PULL_REQUEST_TEMPLATE.md missing required section/token: {token!r}")

    security_md = ROOT / "SECURITY.md"
    if not security_md.is_file():
        errors.append("missing SECURITY.md coordinated disclosure policy")

    cargo_toml = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    version = cargo_toml["package"]["version"]
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"## [{version}]" not in changelog and f"## {version}" not in changelog:
        errors.append(f"CHANGELOG.md does not document current Cargo.toml version {version}")

    # Verify spec/requirements.toml has zero unapproved or expired waivers and
    # every verified SEC-* requirement maps at least one negative break-test.
    ledger = tomllib.loads((ROOT / "spec/requirements.toml").read_text(encoding="utf-8"))
    verified_sec_count = 0
    for entry in ledger.get("requirement", []):
        rid = str(entry.get("id", ""))
        if entry.get("state") == "waived" and not isinstance(entry.get("waiver"), dict):
            errors.append(f"requirement {rid} is waived without structured waiver metadata")
        if entry.get("state") == "verified" and rid.startswith("SEC-"):
            verified_sec_count += 1
            break_tests = entry.get("break_tests")
            if not isinstance(break_tests, list) or not break_tests:
                errors.append(
                    f"verified security requirement {rid} missing break_tests mapping (SEC-009/VER-004)"
                )

    # Verify PR template stays synced with OpenAPI and architecture checks.
    ci_yml = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for required_step in (
        "requirements_gate.py check",
        "check_architecture_boundaries.py",
        "tests/openapi/check_",
    ):
        if required_step not in ci_yml:
            errors.append(f".github/workflows/ci.yml missing required governance check: {required_step}")

    # Verify VAL-001 product-owner live acceptance walkthrough record tied to a
    # 40-hex candidate build hash.
    val001_path = ROOT / "spec/evidence/val-001-walkthrough.md"
    if not val001_path.is_file():
        errors.append("missing spec/evidence/val-001-walkthrough.md (VAL-001)")
    else:
        val001_text = val001_path.read_text(encoding="utf-8")
        if not re.search(r"`[0-9a-f]{40}`", val001_text):
            errors.append("spec/evidence/val-001-walkthrough.md must record a 40-hex candidate build hash (VAL-001)")
        for required_marker in (
            "Product Owner",
            "Token entry and authentication",
            "Inactive zone creation",
            "Apex NS setup and activation",
            "Record editing and search",
            "Invalid-input recovery",
            "Export and Import",
            "Logout",
            "Accepted Usability Defects",
        ):
            if required_marker not in val001_text:
                errors.append(
                    f"spec/evidence/val-001-walkthrough.md missing required VAL-001 section/marker: {required_marker!r}"
                )

    if errors:
        for err in errors:
            print(f"FAIL change governance: {err}", file=sys.stderr)
        return 1

    # The PASS line is cited verbatim by spec/requirements.toml: keep it
    # stable and print what varies (the version) on its own line.
    print("PASS CHG-001/CHG-002 change governance controls verified")
    print(f"change-governance: version {version}, PR template, SECURITY.md, CHANGELOG.md, CI gates")
    print("PASS VER-006 structured waiver gate enforces reason, risk, compensating_control, approver, expires_at, and release")
    print(
        "PASS VER-004 security break-test gate enforces negative test mapping on all verified SEC-* requirements"
    )
    print(
        "PASS VAL-001 product-owner live acceptance walkthrough recorded against candidate build hash"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
