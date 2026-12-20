import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from requirements_gate import (  # noqa: E402
    cargo_test_names,
    check_ledger,
    harness_results,
    load_ledger,
    parse_results,
    requirement_results,
    status_markdown,
)
from spec_requirements import load_requirements, parse_requirements  # noqa: E402

SPEC = """\
**SYS-001 [I]:** release evidence
**REC-010 [I,T]:** root hints

| ID | Increment | REST operation |
|---|---|---|
| MGMT-001 | B0 | `GET /api/v1/capabilities` |
"""
SPEC_IDS = [requirement.id for requirement in parse_requirements(SPEC)]
TESTS = {"a::tests::one", "b::tests::two"}


def ledger(*entries):
    return {"schema_version": 1, "requirement": [dict(entry) for entry in entries]}


def complete():
    return ledger(
        {"id": "SYS-001", "state": "unassessed"},
        {"id": "REC-010", "state": "implemented-unverified", "tests": ["a::tests::one"]},
        {"id": "MGMT-001", "state": "verified", "tests": ["b::tests::two"]},
    )


class SpecParserTests(unittest.TestCase):
    def test_reads_statements_multi_method_statements_and_catalog_rows_in_order(self):
        self.assertEqual(["SYS-001", "REC-010", "MGMT-001"], SPEC_IDS)
        self.assertEqual("I,T", parse_requirements(SPEC)[1].method)
        self.assertEqual("B0", parse_requirements(SPEC)[2].increment)


class LedgerCheckTests(unittest.TestCase):
    def errors(self, value, tests=TESTS):
        return check_ledger(value, SPEC_IDS, tests)

    def test_accepts_complete_ledger(self):
        self.assertEqual([], self.errors(complete()))

    def test_rejects_missing_catalog_row_requirement(self):
        value = complete()
        value["requirement"] = [entry for entry in value["requirement"] if entry["id"] != "MGMT-001"]
        self.assertIn("MGMT-001: missing from ledger", self.errors(value))

    def test_rejects_unknown_and_duplicate_ids(self):
        value = complete()
        value["requirement"] += [{"id": "SYS-999", "state": "planned"}, {"id": "SYS-001", "state": "planned"}]
        errors = self.errors(value)
        self.assertIn("SYS-999: not a SPECS.md requirement", errors)
        self.assertIn("SYS-001: listed more than once", errors)

    def test_rejects_state_outside_the_spec_vocabulary(self):
        value = complete()
        value["requirement"][0]["state"] = "done"
        self.assertTrue(any(error.startswith("SYS-001: state must be one of") for error in self.errors(value)))

    def test_rejects_verified_requirement_without_tests(self):
        value = complete()
        value["requirement"][2]["tests"] = []
        self.assertIn(
            "MGMT-001: a verified requirement must name at least one test or harness check",
            self.errors(value),
        )

    def test_accepts_verified_requirement_with_only_harness_evidence(self):
        value = complete()
        value["requirement"][2]["tests"] = []
        value["requirement"][2]["harness"] = [{"suite": "parity", "pass": "PASS capabilities parity"}]
        self.assertEqual([], self.errors(value))

    def test_rejects_unknown_suite_and_non_pass_lines(self):
        for check in ({"suite": "nightly", "pass": "PASS x"}, {"suite": "parity", "pass": "capabilities"}):
            value = complete()
            value["requirement"][1]["harness"] = [check]
            self.assertTrue(any(error.startswith("REC-010: harness must be") for error in self.errors(value)), check)

    def test_rejects_test_name_that_cargo_does_not_list(self):
        value = complete()
        value["requirement"][1]["tests"] = ["a::tests::renamed"]
        self.assertIn("REC-010: cargo test a::tests::renamed does not exist", self.errors(value))

    def test_rejects_unknown_entry_keys(self):
        value = complete()
        value["requirement"][0]["evidence"] = "trust me"
        self.assertIn("SYS-001: unknown keys evidence", self.errors(value))

    def test_t4_rejects_citation_past_end_of_file(self):
        value = complete()
        value["requirement"][0]["note"] = "Code: src/main.rs:999999"
        errors = self.errors(value)
        self.assertTrue(
            any("src/main.rs:999999 is beyond end of file" in err for err in errors),
            errors,
        )

    def test_t4_rejects_citation_to_missing_file(self):
        value = complete()
        value["requirement"][0]["gaps"] = "Missing in nonexistent/path.rs:10"
        errors = self.errors(value)
        self.assertTrue(
            any("citation nonexistent/path.rs does not exist" in err for err in errors),
            errors,
        )

    def test_t4_rejects_bare_citation_without_directory(self):
        value = complete()
        value["requirement"][0]["note"] = "Code: main.rs:10"
        errors = self.errors(value)
        self.assertTrue(
            any("citation main.rs must be repository-relative" in err for err in errors),
            errors,
        )

    def test_t4_accepts_valid_citation(self):
        value = complete()
        value["requirement"][0]["note"] = "Code: src/main.rs:1-10"
        self.assertEqual([], self.errors(value))

    def test_rejects_verified_sec_requirement_without_break_tests(self):
        spec = SPEC + "\n**SEC-009 [T]:** break tests\n"
        ids = [r.id for r in parse_requirements(spec)]
        value = complete()
        value["requirement"].append(
            {"id": "SEC-009", "state": "verified", "tests": ["a::tests::one"]}
        )
        errors = check_ledger(value, ids, TESTS)
        self.assertTrue(
            any("SEC-009: verified security requirement must name at least one negative test in break_tests" in e for e in errors),
            errors,
        )

    def test_rejects_missing_or_duplicate_break_test_name(self):
        spec = SPEC + "\n**SEC-009 [T]:** break tests\n"
        ids = [r.id for r in parse_requirements(spec)]
        value = complete()
        value["requirement"].append(
            {"id": "SEC-009", "state": "verified", "break_tests": ["a::tests::nonexistent"]}
        )
        errors = check_ledger(value, ids, TESTS)
        self.assertIn("SEC-009: cargo break_test a::tests::nonexistent does not exist", errors)

        dup = complete()
        dup["requirement"].append(
            {"id": "SEC-009", "state": "verified", "break_tests": ["a::tests::one", "a::tests::one"]}
        )
        self.assertIn("SEC-009: break_tests contains duplicates", check_ledger(dup, ids, TESTS))

    def test_accepts_verified_sec_requirement_with_valid_break_tests(self):
        spec = SPEC + "\n**SEC-009 [T]:** break tests\n"
        ids = [r.id for r in parse_requirements(spec)]
        value = complete()
        value["requirement"].append(
            {"id": "SEC-009", "state": "verified", "break_tests": ["a::tests::one"]}
        )
        self.assertEqual([], check_ledger(value, ids, TESTS))

    def test_run_results_enforce_break_tests_pass_and_not_ignored(self):
        entries = [
            {"id": "SEC-009", "state": "verified", "break_tests": ["a::tests::one"]},
        ]
        _, errors = requirement_results(entries, {"a::tests::one": "FAILED"}, dirty=False)
        self.assertIn("SEC-009: a::tests::one FAILED", errors)
        _, errors = requirement_results(entries, {"a::tests::one": "ignored"}, dirty=False)
        self.assertIn("SEC-009: verified but 1 test(s) did not run", errors)
        _, errors = requirement_results(entries, {"a::tests::one": "ok"}, dirty=False)
        self.assertEqual([], errors)


class RunResultTests(unittest.TestCase):
    def test_run_asks_cargo_for_every_test_and_break_test_once(self):
        entries = [
            {"id": "SEC-009", "state": "verified", "tests": ["a::tests::one"], "break_tests": ["b::tests::two"]},
            {"id": "SEC-010", "state": "verified", "break_tests": ["a::tests::one", "c::tests::three"]},
        ]
        self.assertEqual(["a::tests::one", "b::tests::two", "c::tests::three"], cargo_test_names(entries))

    def test_a_failure_in_any_test_binary_fails_the_name(self):
        output = "test a::tests::one ... ok\ntest b::tests::two ... ok\ntest a::tests::one ... FAILED\n"
        self.assertEqual({"a::tests::one": "FAILED", "b::tests::two": "ok"}, parse_results(output))

    def test_reports_failed_and_missing_tests(self):
        _, errors = requirement_results(complete()["requirement"], {"a::tests::one": "FAILED"}, dirty=False)
        self.assertIn("REC-010: a::tests::one FAILED", errors)
        self.assertIn("MGMT-001: b::tests::two produced no result", errors)

    def test_verified_requirement_needs_a_clean_commit_and_every_test_run(self):
        entries = complete()["requirement"]
        _, errors = requirement_results(entries, {"a::tests::one": "ok", "b::tests::two": "ok"}, dirty=True)
        self.assertIn("MGMT-001: verified requires a clean candidate commit", errors)
        _, errors = requirement_results(entries, {"a::tests::one": "ok", "b::tests::two": "ignored"}, dirty=False)
        self.assertIn("MGMT-001: verified but 1 test(s) did not run", errors)

    def test_clean_passing_run_has_no_errors(self):
        report, errors = requirement_results(
            complete()["requirement"], {"a::tests::one": "ok", "b::tests::two": "ok"}, dirty=False
        )
        self.assertEqual([], errors)
        self.assertEqual(["b::tests::two"], report["MGMT-001"]["passed"])


class HarnessResultTests(unittest.TestCase):
    def entries(self, state="verified"):
        return ledger(
            {"id": "MGMT-001", "state": state, "harness": [
                {"suite": "parity", "pass": "PASS capabilities parity"},
                {"suite": "parity", "pass": "PASS export parity"},
            ]},
        )["requirement"]

    def test_requires_the_exact_pass_line(self):
        log = "PASS capabilities parity\nPASS export parity, extended\n"
        report = harness_results(self.entries(), {"parity": (0, log)})
        self.assertEqual({"PASS capabilities parity": "ok", "PASS export parity": "missing"}, report["MGMT-001"])
        _, errors = requirement_results(self.entries(), {}, dirty=False, harness=report)
        self.assertIn("MGMT-001: harness check missing: PASS export parity", errors)

    def test_a_failed_suite_passes_none_of_its_checks(self):
        log = "PASS capabilities parity\nPASS export parity\n"
        report = harness_results(self.entries(), {"parity": (1, log)})
        self.assertEqual({"suite_failed"}, set(report["MGMT-001"].values()))

    def test_verified_requirement_fails_when_its_suite_did_not_run(self):
        report = harness_results(self.entries(), {})
        _, errors = requirement_results(self.entries(), {}, dirty=False, harness=report)
        self.assertIn("MGMT-001: verified but 2 harness check(s) did not run", errors)
        _, errors = requirement_results(self.entries("implemented-unverified"), {}, dirty=False, harness=report)
        self.assertEqual([], errors)

    def test_all_checks_present_on_a_clean_commit_pass(self):
        log = "noise\nPASS capabilities parity\nPASS export parity\n"
        report = harness_results(self.entries(), {"parity": (0, log)})
        _, errors = requirement_results(self.entries(), {}, dirty=False, harness=report)
        self.assertEqual([], errors)


class RepositoryLedgerTests(unittest.TestCase):
    def test_repository_ledger_accounts_for_every_spec_requirement(self):
        spec_ids = [requirement.id for requirement in load_requirements(ROOT / "SPECS.md")]
        self.assertEqual([], check_ledger(load_ledger(ROOT / "spec/requirements.toml"), spec_ids, None))

    def test_status_counts_every_requirement(self):
        entries = load_ledger(ROOT / "spec/requirements.toml")["requirement"]
        self.assertIn(f"| **All** | **{len(entries)}** |", status_markdown(entries))

    def test_evidence_index_maps_every_requirement_and_catches_missing(self):
        from requirements_gate import build_evidence_index

        index, errors = build_evidence_index(
            ROOT / "SPECS.md",
            ROOT / "spec/requirements.toml",
            commit="0" * 40,
            dirty=False,
        )
        self.assertEqual([], errors)
        self.assertEqual(index["total_requirements"], 141)
        self.assertEqual(index["missing_requirements"], [])
        self.assertEqual(index["orphan_requirements"], [])
        self.assertTrue(all("rfcs" in row and "source_section" in row for row in index["requirements"]))


if __name__ == "__main__":
    unittest.main()
