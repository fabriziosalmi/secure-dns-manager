"""Unit and break tests for scripts/check_conformance_wiring.py."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_conformance_wiring as ccw

IGNORED_LIST = """\
resolver::iterator::tests::interop_over_tcp: test
dnssec::rrsig::tests::rsa_serial_wrap: test

2 tests, 0 benchmarks
"""


def _tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _base_files() -> dict[str, str]:
    return {
        ".github/workflows/ci.yml": (
            "jobs:\n  t:\n    steps:\n"
            "      - name: Wired\n        run: bash tests/conformance/wired.sh\n"
            "      - name: Exact\n"
            "        run: cargo test --bin rdns -- --ignored --exact dnssec::rrsig::tests::rsa_serial_wrap\n"
        ),
        "tests/conformance/wired.sh": (
            "#!/usr/bin/env bash\n"
            "cargo test --bin rdns resolver::iterator::tests::interop_over_tcp -- --ignored --exact\n"
        ),
        "tests/conformance/manual.sh": "#!/usr/bin/env bash\necho manual\n",
        "tests/conformance/not-in-ci.toml": '[scripts]\n"manual.sh" = "needs a live resolver"\n',
    }


class ConformanceWiringTests(unittest.TestCase):
    def check(self, files: dict[str, str]) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, files)
            return ccw.wiring_problems(root) + ccw.test_name_problems(root, ccw.parse_test_list(IGNORED_LIST))

    def test_real_repository_wiring_passes(self) -> None:
        self.assertEqual(ccw.wiring_problems(REPO_ROOT), [])

    def test_clean_tree_passes(self) -> None:
        self.assertEqual(self.check(_base_files()), [])

    def test_break_unlisted_script_that_no_workflow_runs_fails(self) -> None:
        files = _base_files()
        files["tests/conformance/forgotten.sh"] = "#!/usr/bin/env bash\n"
        problems = self.check(files)
        self.assertEqual(len(problems), 1)
        self.assertIn("forgotten.sh: no workflow runs it", problems[0])

    def test_break_listed_script_that_a_workflow_runs_fails(self) -> None:
        files = _base_files()
        files["tests/conformance/not-in-ci.toml"] += '"wired.sh" = "stale"\n'
        problems = self.check(files)
        self.assertEqual(len(problems), 1)
        self.assertIn("lists wired.sh, but a workflow runs it", problems[0])

    def test_break_listed_script_that_does_not_exist_fails(self) -> None:
        files = _base_files()
        files["tests/conformance/not-in-ci.toml"] += '"gone.sh" = "removed long ago"\n'
        self.assertIn("lists gone.sh, which does not exist", " ".join(self.check(files)))

    def test_break_empty_reason_fails(self) -> None:
        files = _base_files()
        files["tests/conformance/not-in-ci.toml"] = '[scripts]\n"manual.sh" = "  "\n'
        self.assertIn("manual.sh has no reason", " ".join(self.check(files)))

    def test_break_script_named_only_in_a_comment_or_step_name_is_not_run(self) -> None:
        files = _base_files()
        files[".github/workflows/ci.yml"] = (
            "# bash tests/conformance/wired.sh\n"
            "jobs:\n  t:\n    steps:\n      - name: wired.sh\n        run: echo nothing\n"
        )
        self.assertIn("wired.sh: no workflow runs it", " ".join(self.check(files)))

    def test_break_script_run_only_by_another_script_is_not_run_in_ci(self) -> None:
        files = _base_files()
        files["tests/conformance/inner.sh"] = "#!/usr/bin/env bash\n"
        files["tests/conformance/wired.sh"] += 'bash "$(dirname "$0")/inner.sh"\n'
        self.assertIn("inner.sh: no workflow runs it", " ".join(self.check(files)))

    def test_break_name_that_is_a_suffix_of_another_script_does_not_count(self) -> None:
        files = _base_files()
        files["tests/conformance/ired.sh"] = "#!/usr/bin/env bash\n"
        self.assertIn("ired.sh: no workflow runs it", " ".join(self.check(files)))

    def test_break_renamed_test_in_a_script_fails(self) -> None:
        files = _base_files()
        files["tests/conformance/wired.sh"] = files["tests/conformance/wired.sh"].replace(
            "interop_over_tcp", "interop_over_tcp_renamed"
        )
        problems = self.check(files)
        self.assertEqual(len(problems), 1)
        self.assertIn("tests/conformance/wired.sh", problems[0])
        self.assertIn("interop_over_tcp_renamed", problems[0])

    def test_break_renamed_test_in_a_workflow_fails(self) -> None:
        files = _base_files()
        files[".github/workflows/ci.yml"] = files[".github/workflows/ci.yml"].replace(
            "rsa_serial_wrap", "rsa_serial_wrap_old"
        )
        self.assertIn("rsa_serial_wrap_old", " ".join(self.check(files)))

    def test_break_empty_test_list_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _tree(root, _base_files())
            self.assertIn("the test list is empty", " ".join(ccw.test_name_problems(root, set())))

    def test_list_parser_keeps_only_test_lines(self) -> None:
        self.assertEqual(
            ccw.parse_test_list(IGNORED_LIST),
            {"resolver::iterator::tests::interop_over_tcp", "dnssec::rrsig::tests::rsa_serial_wrap"},
        )


if __name__ == "__main__":
    unittest.main()
