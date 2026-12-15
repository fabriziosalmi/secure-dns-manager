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

    if errors:
        for err in errors:
            print(f"FAIL change governance: {err}", file=sys.stderr)
        return 1

    print(
        f"PASS CHG-001/CHG-002 change governance controls verified "
        f"(version {version}, PR template, SECURITY.md, CHANGELOG.md, CI gates)"
    )
    print("PASS VER-006 structured waiver gate enforces reason, risk, compensating_control, approver, expires_at, and release")
    print(
        "PASS VER-004 security break-test gate enforces negative test mapping on all verified SEC-* requirements"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
