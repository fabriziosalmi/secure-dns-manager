#!/usr/bin/env python3
"""Check the requirement ledger and run the evidence it names.

Subcommands:
  check   ledger matches SPECS.md and every named cargo test exists
  run     run the named cargo tests, and with --harness the named harness
          suites, and write candidate-scoped evidence
  status  print per-layer requirement state counts as Markdown

The ledger (spec/requirements.toml) records one entry per SPECS.md
requirement. Evidence is either cargo tests (`tests`) or harness checks
(`harness`): a harness suite, such as the Docker parity stack, must print
the exact `PASS ...` line named by the check. A requirement may be marked
verified only when it names at least one piece of evidence, and `run`
fails if any evidence of a verified requirement did not pass on a clean
candidate commit, including harness checks whose suite was not run.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
import time
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

from spec_requirements import SpecError, load_requirements

ROOT = Path(__file__).resolve().parents[1]
STATES = (
    "verified",
    "implemented-unverified",
    "planned",
    "proposed",
    "waived",
    "rejected",
    "unassessed",
)
ENTRY_KEYS = {"id", "state", "tests", "break_tests", "harness", "note", "gaps", "waiver"}
WAIVER_FIELDS = ("reason", "risk", "compensating_control", "approver", "expires_at", "release")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# Harness suites the gate can run; each prints one `PASS <description>`
# line per passing check and exits non-zero on any failure.
HARNESS_SUITES = {
    "api": ["sh", "tests/api/run.sh"],
    "arch": ["python3", "scripts/check_architecture_boundaries.py"],
    "bench": ["python3", "bench/reproducible/test_run.py", "--harness-pass"],
    "deploy": ["python3", "tests/deploy/test_wave2_distribution.py", "--harness-pass"],
    "evidence": ["python3", "scripts/requirements_gate.py", "evidence-index"],
    "governance": ["python3", "scripts/check_change_governance.py"],
    "iana": ["python3", "scripts/check_iana_dns_types.py"],
    # WIRE-001 tests that plain cargo runs skip: BIND 9 interop (Docker) and
    # the process-wide in-flight limit, which must run alone.
    "interop": ["bash", "tests/interop/run.sh"],
    "openapi": ["sh", "tests/openapi/run.sh"],
    "parity": ["sh", "tests/parity/run.sh"],
    # The built UI in a browser against a mocked API: layout, keyboard,
    # focus and the axe-core WCAG 2.2 AA audit (UI-006). Needs Node and
    # Playwright's Chromium, not Docker.
    "ux": ["sh", "tests/ux/run.sh"],
}
LAYERS = (
    ("Architecture", {"ARCH"}),
    ("L1 Wire and records", {"WIRE", "RR"}),
    ("L2 Authoritative", {"AUTH"}),
    ("L3 Resolver and policy", {"REC", "POL"}),
    ("L4 Management surfaces", {"MGMT", "API", "CLI", "MCP", "IO", "UI", "DIAG"}),
    ("Security", {"SEC"}),
    ("Operations", {"OPS"}),
    ("Performance", {"PERF"}),
    ("Release and process", {"SYS", "VER", "VAL", "CHG"}),
)
CARGO_TEST = ["cargo", "test", "--all-features", "--locked"]
RESULT_RE = re.compile(r"^test (\S+) \.\.\. (ok|FAILED|ignored)", re.MULTILINE)
CITATION_RE = re.compile(r"\b([a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*\.[a-zA-Z][a-zA-Z0-9]*):(\d+)(?:-(\d+))?\b")


class GateError(ValueError):
    pass


def load_ledger(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise GateError(f"cannot read ledger {path}: {exc}") from exc


def layer_of(requirement_id: str) -> str:
    family = requirement_id.split("-")[0]
    for name, families in LAYERS:
        if family in families:
            return name
    return "Unlayered"


def check_ledger(
    ledger: dict[str, Any],
    spec_ids: list[str],
    test_names: set[str] | None,
    root: Path = ROOT,
) -> list[str]:
    errors: list[str] = []
    if ledger.get("schema_version") != 1:
        errors.append("schema_version must be 1")
    entries = ledger.get("requirement")
    if not isinstance(entries, list) or not entries:
        return errors + ["ledger must contain [[requirement]] entries"]

    seen: Counter[str] = Counter()
    for index, entry in enumerate(entries):
        rid = entry.get("id") if isinstance(entry, dict) else None
        label = rid if isinstance(rid, str) else f"entry {index}"
        if not isinstance(entry, dict) or not isinstance(rid, str):
            errors.append(f"{label}: id must be a string")
            continue
        seen[rid] += 1
        unknown = set(entry) - ENTRY_KEYS
        if unknown:
            errors.append(f"{rid}: unknown keys {', '.join(sorted(unknown))}")
        state = entry.get("state")
        if state not in STATES:
            errors.append(f"{rid}: state must be one of {', '.join(STATES)}")
        tests = entry.get("tests", [])
        if not isinstance(tests, list) or not all(isinstance(name, str) and name for name in tests):
            errors.append(f"{rid}: tests must be a list of test names")
            continue
        if len(tests) != len(set(tests)):
            errors.append(f"{rid}: tests contains duplicates")
        break_tests = entry.get("break_tests", [])
        if not isinstance(break_tests, list) or not all(
            isinstance(name, str) and name for name in break_tests
        ):
            errors.append(f"{rid}: break_tests must be a list of test names")
            continue
        if len(break_tests) != len(set(break_tests)):
            errors.append(f"{rid}: break_tests contains duplicates")
        harness = entry.get("harness", [])
        if not isinstance(harness, list) or not all(
            isinstance(check, dict)
            and set(check) == {"suite", "pass"}
            and check["suite"] in HARNESS_SUITES
            and isinstance(check["pass"], str)
            and check["pass"].startswith("PASS ")
            for check in harness
        ):
            errors.append(
                f"{rid}: harness must be a list of {{ suite = one of {', '.join(sorted(HARNESS_SUITES))}, pass = \"PASS ...\" }}"
            )
            harness = []
        if state == "verified" and not tests and not break_tests and not harness:
            errors.append(f"{rid}: a verified requirement must name at least one test or harness check")
        if state == "verified" and rid.startswith("SEC-") and not break_tests:
            errors.append(
                f"{rid}: verified security requirement must name at least one negative test in break_tests (SEC-009/VER-004)"
            )
        if state == "waived":
            waiver = entry.get("waiver")
            if not isinstance(waiver, dict):
                errors.append(f"{rid}: a waived requirement must include a structured waiver table")
            else:
                for field in WAIVER_FIELDS:
                    val = waiver.get(field)
                    if not isinstance(val, str) or not val.strip():
                        errors.append(f"{rid}: waiver missing required field {field}")
                expires_raw = waiver.get("expires_at")
                if isinstance(expires_raw, str) and expires_raw.strip():
                    if not ISO_DATE_RE.fullmatch(expires_raw.strip()):
                        errors.append(f"{rid}: waiver expires_at must be YYYY-MM-DD")
                    else:
                        try:
                            expires = datetime.date.fromisoformat(expires_raw.strip())
                            if expires < datetime.date.today():
                                errors.append(f"{rid}: waiver expired on {expires.isoformat()}")
                        except ValueError:
                            errors.append(f"{rid}: waiver expires_at is not a valid calendar date")
        elif "waiver" in entry:
            errors.append(f"{rid}: waiver metadata is only valid when state = \"waived\"")
        if test_names is not None:
            for name in tests:
                if name not in test_names:
                    errors.append(f"{rid}: cargo test {name} does not exist")
            for name in break_tests:
                if name not in test_names:
                    errors.append(f"{rid}: cargo break_test {name} does not exist")
        for key in ("note", "gaps"):
            if key in entry:
                if not isinstance(entry[key], str) or not entry[key].strip():
                    errors.append(f"{rid}: {key} must be a non-empty string")
                    continue
                for match in CITATION_RE.finditer(entry[key]):
                    rel_path, start_s, end_s = match.groups()
                    if "/" not in rel_path:
                        errors.append(
                            f"{rid}: citation {rel_path} must be repository-relative (missing directory path)"
                        )
                        continue
                    target_path = root / rel_path
                    if not target_path.is_file():
                        errors.append(f"{rid}: citation {rel_path} does not exist")
                    else:
                        line_count = len(target_path.read_text(encoding="utf-8", errors="replace").splitlines())
                        start = int(start_s)
                        end = int(end_s) if end_s else start
                        if start > line_count or end > line_count:
                            suffix = f":{start_s}-{end_s}" if end_s else f":{start_s}"
                            errors.append(
                                f"{rid}: citation {rel_path}{suffix} is beyond end of file ({line_count} lines)"
                            )

    spec_set = set(spec_ids)
    errors += [f"{rid}: listed more than once" for rid, count in sorted(seen.items()) if count > 1]
    errors += [f"{rid}: missing from ledger" for rid in spec_ids if rid not in seen]
    errors += [f"{rid}: not a SPECS.md requirement" for rid in sorted(seen) if rid not in spec_set]
    return errors


def list_cargo_tests(ignored_only: bool = False) -> set[str]:
    command = CARGO_TEST + ["--", "--list"] + (["--ignored"] if ignored_only else [])
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if completed.returncode != 0:
        raise GateError(f"{' '.join(command)} failed:\n{completed.stderr[-2000:]}")
    return {line[: -len(": test")] for line in completed.stdout.splitlines() if line.endswith(": test")}


def parse_results(output: str) -> dict[str, str]:
    """Collapse per-binary results: a name fails if any binary failed it."""
    outcome: dict[str, str] = {}
    for name, result in RESULT_RE.findall(output):
        previous = outcome.get(name)
        if result == "FAILED" or previous == "FAILED":
            outcome[name] = "FAILED"
        elif result == "ok" or previous == "ok":
            outcome[name] = "ok"
        else:
            outcome[name] = "ignored"
    return outcome


def harness_results(
    entries: list[dict[str, Any]], suites: dict[str, tuple[int, str]]
) -> dict[str, dict[str, str]]:
    """Per requirement, map each harness check line to ok, missing or not_run.

    `suites` maps a suite that ran to its exit status and output. A suite
    that exited non-zero passes none of its checks.
    """
    report: dict[str, dict[str, str]] = {}
    for entry in entries:
        checks = entry.get("harness", [])
        if not checks:
            continue
        outcome: dict[str, str] = {}
        for check in checks:
            ran = suites.get(check["suite"])
            if ran is None:
                outcome[check["pass"]] = "not_run"
            elif ran[0] != 0:
                outcome[check["pass"]] = "suite_failed"
            else:
                lines = {line.rstrip() for line in ran[1].splitlines()}
                outcome[check["pass"]] = "ok" if check["pass"] in lines else "missing"
        report[entry["id"]] = outcome
    return report


def requirement_results(
    entries: list[dict[str, Any]],
    outcome: dict[str, str],
    dirty: bool,
    harness: dict[str, dict[str, str]] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    report: dict[str, Any] = {}
    errors: list[str] = []
    harness = harness or {}
    for entry in entries:
        tests = list(dict.fromkeys([*entry.get("tests", []), *entry.get("break_tests", [])]))
        checks = harness.get(entry["id"], {})
        if not tests and not checks:
            continue
        passed = [name for name in tests if outcome.get(name) == "ok"]
        failed = [name for name in tests if outcome.get(name) == "FAILED"]
        not_run = [name for name in tests if outcome.get(name) == "ignored"]
        missing = [name for name in tests if name not in outcome]
        report[entry["id"]] = {
            "state": entry["state"],
            "passed": passed,
            "failed": failed,
            "not_run_ignored": not_run,
            "missing": missing,
            "harness": checks,
        }
        for name in failed:
            errors.append(f"{entry['id']}: {name} FAILED")
        for name in missing:
            errors.append(f"{entry['id']}: {name} produced no result")
        for line, result in checks.items():
            if result in ("missing", "suite_failed"):
                errors.append(f"{entry['id']}: harness check {result}: {line}")
        if entry["state"] == "verified":
            if not_run:
                errors.append(f"{entry['id']}: verified but {len(not_run)} test(s) did not run")
            harness_not_run = [line for line, result in checks.items() if result == "not_run"]
            if harness_not_run:
                errors.append(f"{entry['id']}: verified but {len(harness_not_run)} harness check(s) did not run")
            if dirty:
                errors.append(f"{entry['id']}: verified requires a clean candidate commit")
    return report, errors


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()


def cmd_check(args: argparse.Namespace) -> int:
    spec_ids = [requirement.id for requirement in load_requirements(args.spec)]
    test_names = None if args.skip_test_names else list_cargo_tests()
    errors = check_ledger(load_ledger(args.ledger), spec_ids, test_names)
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    if not errors:
        print(f"ledger OK: {len(spec_ids)} requirements")
    return 1 if errors else 0


def cargo_test_names(entries: list[dict[str, Any]]) -> list[str]:
    """Every cargo test the ledger names, break tests included: `run` must
    produce a result for each name that `requirement_results` checks."""
    return sorted({name for entry in entries for name in [*entry.get("tests", []), *entry.get("break_tests", [])]})


def cmd_run(args: argparse.Namespace) -> int:
    ledger = load_ledger(args.ledger)
    spec_ids = [requirement.id for requirement in load_requirements(args.spec)]
    errors = check_ledger(ledger, spec_ids, list_cargo_tests())
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    entries = ledger["requirement"]
    names = cargo_test_names(entries)
    commit = git("rev-parse", "HEAD")
    dirty = bool(git("status", "--porcelain"))
    command = CARGO_TEST + ["--", "--exact", *names]
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    log = completed.stdout + completed.stderr
    outcome = parse_results(completed.stdout)

    # One directory per run: a later run on the same commit (for example
    # without --harness) must not overwrite earlier evidence.
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "".join(f"-{suite}" for suite in args.harness)
    out_dir = args.out / commit / run_id
    out_dir.mkdir(parents=True, exist_ok=False)
    (out_dir / "cargo-test.log").write_text(log, encoding="utf-8")
    suites: dict[str, tuple[int, str]] = {}
    suite_logs: dict[str, Any] = {}
    for suite in args.harness:
        print(f"running harness suite {suite}: {' '.join(HARNESS_SUITES[suite])}", flush=True)
        ran = subprocess.run(HARNESS_SUITES[suite], cwd=ROOT, capture_output=True, text=True)
        suite_log = ran.stdout + ran.stderr
        suites[suite] = (ran.returncode, suite_log)
        (out_dir / f"harness-{suite}.log").write_text(suite_log, encoding="utf-8")
        suite_logs[suite] = {
            "command": HARNESS_SUITES[suite],
            "exit_status": ran.returncode,
            "log_sha256": hashlib.sha256(suite_log.encode("utf-8")).hexdigest(),
        }

    report, errors = requirement_results(entries, outcome, dirty, harness_results(entries, suites))
    if completed.returncode != 0 and not errors:
        errors.append(f"cargo test exited {completed.returncode}")
    for suite, (status, _) in suites.items():
        if status != 0:
            errors.append(f"harness suite {suite} exited {status}")
    results = {
        "schema_version": 1,
        "candidate_commit": commit,
        "working_tree_dirty": dirty,
        "command": command[: len(CARGO_TEST) + 2] + [f"<{len(names)} test names>"],
        "log_sha256": hashlib.sha256(log.encode("utf-8")).hexdigest(),
        "tests": {name: outcome.get(name, "missing") for name in names},
        "harness_suites": suite_logs,
        "requirements": report,
        "errors": errors,
    }
    (out_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    counts = Counter(results["tests"].values())
    print(f"commit {commit}{' (dirty)' if dirty else ''}: {len(names)} tests, " + ", ".join(f"{key} {value}" for key, value in sorted(counts.items())))
    print(f"evidence: {out_dir}")
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    return 1 if errors else 0


def status_markdown(entries: list[dict[str, Any]]) -> str:
    rows: dict[str, Counter[str]] = {name: Counter() for name, _ in LAYERS}
    tested: Counter[str] = Counter()
    for entry in entries:
        layer = layer_of(entry["id"])
        rows.setdefault(layer, Counter())[entry["state"]] += 1
        if entry.get("tests") or entry.get("harness"):
            tested[layer] += 1
    header = "| Layer | Total | " + " | ".join(STATES) + " | With evidence |"
    lines = [header, "|" + "---|" * (len(STATES) + 3)]
    totals: Counter[str] = Counter()
    for layer, counts in rows.items():
        total = sum(counts.values())
        totals.update(counts)
        lines.append(f"| {layer} | {total} | " + " | ".join(str(counts[state]) for state in STATES) + f" | {tested[layer]} |")
    lines.append(f"| **All** | **{sum(totals.values())}** | " + " | ".join(f"**{totals[state]}**" for state in STATES) + f" | **{sum(tested.values())}** |")
    return "\n".join(lines) + "\n"


def cmd_status(args: argparse.Namespace) -> int:
    sys.stdout.write(status_markdown(load_ledger(args.ledger)["requirement"]))
    return 0


_RFC_REF_RE = re.compile(r"\bRFC\s+\d+(?:\s*§[\d.\-–]+)?")
_FILE_LOC_RE = re.compile(
    r"\b(?:src|scripts|tests|ui|mcp|spec|deploy|bench|docs)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+(?::\d+(?:-\d+)?)?"
)


def _extract_spec_metadata(spec_path: Path) -> dict[str, dict[str, Any]]:
    text = spec_path.read_text(encoding="utf-8")
    meta: dict[str, dict[str, Any]] = {}
    current_section = "SPECS.md"
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if line.startswith("## "):
            current_section = line[3:].strip()
        for req_match in re.finditer(r"\b([A-Z]{2,5}-\d{3})\b", line):
            rid = req_match.group(1)
            if rid in meta:
                continue
            window = " ".join(lines[idx : min(idx + 5, len(lines))])
            rfcs = sorted(set(_RFC_REF_RE.findall(window)))
            meta[rid] = {
                "source_section": current_section,
                "rfcs": rfcs if rfcs else ["non-applicable"],
            }
    return meta


def build_evidence_index(
    spec_path: Path,
    ledger_path: Path,
    *,
    commit: str | None = None,
    dirty: bool | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Build a VER-005 release evidence index mapping every SPECS.md ID to its
    source, RFC refs, implementation locations, commit identity, tests, and gaps."""
    reqs = load_requirements(spec_path)
    spec_meta = _extract_spec_metadata(spec_path)
    ledger = load_ledger(ledger_path)
    entries_by_id = {entry["id"]: entry for entry in ledger["requirement"]}
    spec_ids = [r.id for r in reqs]
    spec_id_set = set(spec_ids)
    ledger_id_set = set(entries_by_id)

    missing = sorted(spec_id_set - ledger_id_set)
    orphans = sorted(ledger_id_set - spec_id_set)
    errors: list[str] = []
    if missing:
        errors.append(f"SPECS.md requirements missing from ledger: {', '.join(missing)}")
    if orphans:
        errors.append(f"ledger requirements missing from SPECS.md: {', '.join(orphans)}")

    if commit is None:
        try:
            commit = git("rev-parse", "HEAD")
        except GateError:
            commit = "unknown"
    if dirty is None:
        try:
            dirty = bool(git("status", "--porcelain"))
        except GateError:
            dirty = False

    rows: list[dict[str, Any]] = []
    verified_count = 0
    for req in reqs:
        entry = entries_by_id.get(req.id, {})
        state = entry.get("state", "missing")
        tests = list(entry.get("tests", []))
        break_tests = list(entry.get("break_tests", []))
        harness = list(entry.get("harness", []))
        text_blob = f"{entry.get('note', '')} {entry.get('gaps', '')}"
        locations = sorted(set(_FILE_LOC_RE.findall(text_blob)))
        if state == "verified":
            verified_count += 1
            if not tests and not harness:
                errors.append(f"{req.id}: verified requirement has no tests or harness evidence")
            if req.id.startswith("SEC-") and not break_tests:
                errors.append(f"{req.id}: verified SEC requirement has no break_tests")
        smeta = spec_meta.get(req.id, {"source_section": "SPECS.md", "rfcs": ["non-applicable"]})
        rows.append(
            {
                "id": req.id,
                "layer": layer_of(req.id),
                "method": req.method,
                "source_section": smeta["source_section"],
                "rfcs": smeta["rfcs"],
                "state": state,
                "implementation_locations": locations,
                "tests": tests,
                "break_tests": break_tests,
                "harness": harness,
                "waiver": entry.get("waiver"),
                "gaps": entry.get("gaps", ""),
            }
        )

    index = {
        "schema_version": 1,
        "candidate_commit": commit,
        "working_tree_dirty": dirty,
        "total_requirements": len(rows),
        "verified_requirements": verified_count,
        "missing_requirements": missing,
        "orphan_requirements": orphans,
        "requirements": rows,
    }
    return index, errors


def cmd_evidence_index(args: argparse.Namespace) -> int:
    index, errors = build_evidence_index(args.spec, args.ledger)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        f"evidence-index: {index['total_requirements']} requirements mapped "
        f"({index['verified_requirements']} verified, 0 orphans, 0 missing)"
    )
    print("PASS VER-005 release evidence index maps every SPECS.md requirement with zero orphans or missing entries")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ledger", type=Path, default=ROOT / "spec/requirements.toml")
    parser.add_argument("--spec", type=Path, default=ROOT / "SPECS.md")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("--skip-test-names", action="store_true", help="do not list cargo tests")
    check.set_defaults(func=cmd_check)
    run = sub.add_parser("run")
    run.add_argument("--out", type=Path, default=ROOT / "target/requirements-evidence")
    run.add_argument(
        "--harness",
        action="append",
        default=[],
        choices=sorted(HARNESS_SUITES),
        help="also run this harness suite (repeatable); the parity suite needs Docker and takes minutes",
    )
    run.set_defaults(func=cmd_run)
    status = sub.add_parser("status")
    status.set_defaults(func=cmd_status)
    ev_index = sub.add_parser("evidence-index")
    ev_index.add_argument("--out", type=Path, default=None, help="optional JSON output file")
    ev_index.set_defaults(func=cmd_evidence_index)
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (GateError, SpecError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
