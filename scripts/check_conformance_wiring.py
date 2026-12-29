#!/usr/bin/env python3
"""Fail when a conformance script silently stops being exercised.

Two checks:

1. Every ``tests/conformance/*.sh`` is either named by a GitHub workflow
   or listed in ``tests/conformance/not-in-ci.toml`` with the reason it is
   not. Only a workflow counts: a script that another script runs or
   sources is not thereby run in CI, because the caller may stop early
   (``test_interop_timeout_validation.sh`` starts the recursive TCP
   profiles only to see them reject a bad timeout). A listed script that a
   workflow does name is an error too, so the list cannot go stale in
   either direction.

2. With ``--test-list``, every Rust test path that a script or a workflow
   runs with ``--exact`` must be one of the ignored tests of the ``rdns``
   binary. ``cargo test -- --ignored --exact NAME`` exits 0 when NAME
   matches nothing, so a renamed test would otherwise pass as "0 passed".
   Produce the list with:

       cargo test --all-features --locked --bin rdns -- --list --ignored
"""
from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFORMANCE_DIR = Path("tests/conformance")
WORKFLOW_DIR = Path(".github/workflows")
MANIFEST = CONFORMANCE_DIR / "not-in-ci.toml"

TEST_PATH_RE = re.compile(r"\b((?:[a-z_][a-z0-9_]*::){2,}[a-z_][a-z0-9_]*)\b")


def _code_text(path: Path) -> str:
    """The file without whole-line comments, which name tests without running them."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def _workflow_text(path: Path) -> str:
    """Workflow lines that can run something: no comments and no step names."""
    kept = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#") or re.match(r"(-\s+)?name:", stripped):
            continue
        kept.append(line)
    return "\n".join(kept)


def _mentions(text: str, script_name: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(script_name)}\b", text) is not None


def scripts(root: Path) -> list[Path]:
    return sorted((root / CONFORMANCE_DIR).glob("*.sh"))


def workflows(root: Path) -> list[Path]:
    return sorted((root / WORKFLOW_DIR).glob("*.yml")) + sorted((root / WORKFLOW_DIR).glob("*.yaml"))


def reachable_scripts(root: Path) -> set[str]:
    """Names of the scripts a workflow names in a line that can run something."""
    texts = [_workflow_text(path) for path in workflows(root)]
    return {path.name for path in scripts(root) if any(_mentions(text, path.name) for text in texts)}


def load_manifest(root: Path) -> dict[str, str]:
    path = root / MANIFEST
    if not path.exists():
        return {}
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    entries = data.get("scripts", {})
    if not isinstance(entries, dict):
        raise ValueError(f"{MANIFEST}: [scripts] must be a table of name = reason")
    return entries


def wiring_problems(root: Path) -> list[str]:
    problems = []
    names = {path.name for path in scripts(root)}
    reached = reachable_scripts(root)
    manifest = load_manifest(root)
    for name, reason in sorted(manifest.items()):
        if name not in names:
            problems.append(f"{MANIFEST}: lists {name}, which does not exist")
        elif name in reached:
            problems.append(f"{MANIFEST}: lists {name}, but a workflow runs it; remove the entry")
        if not isinstance(reason, str) or not reason.strip():
            problems.append(f"{MANIFEST}: {name} has no reason")
    for name in sorted(names - reached - set(manifest)):
        problems.append(
            f"{CONFORMANCE_DIR / name}: no workflow runs it and {MANIFEST} does not say why"
        )
    return problems


def exact_test_paths(root: Path) -> dict[str, set[str]]:
    """Test paths each script or workflow passes to ``--exact``, keyed by file."""
    found: dict[str, set[str]] = {}
    for path in scripts(root) + workflows(root):
        text = _code_text(path)
        if "--exact" not in text:
            continue
        paths = set(TEST_PATH_RE.findall(text))
        if paths:
            found[str(path.relative_to(root))] = paths
    return found


def parse_test_list(text: str) -> set[str]:
    return {line[: -len(": test")] for line in text.splitlines() if line.endswith(": test")}


def test_name_problems(root: Path, ignored_tests: set[str]) -> list[str]:
    if not ignored_tests:
        return ["the test list is empty: was it produced with `-- --list --ignored`?"]
    problems = []
    for rel, paths in sorted(exact_test_paths(root).items()):
        for test in sorted(paths - ignored_tests):
            problems.append(f"{rel}: runs `--ignored --exact {test}`, which is not an ignored test of the rdns binary")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--test-list", type=Path, help="output of `cargo test --bin rdns -- --list --ignored`")
    args = parser.parse_args(argv)

    problems = wiring_problems(args.root)
    if args.test_list is not None:
        problems += test_name_problems(args.root, parse_test_list(args.test_list.read_text(encoding="utf-8")))

    if problems:
        for problem in problems:
            print(f"FAIL {problem}")
        return 1
    total = len(scripts(args.root))
    reached = len(reachable_scripts(args.root))
    print(f"PASS {reached} of {total} conformance scripts run in CI; {total - reached} listed in {MANIFEST} with a reason")
    if args.test_list is not None:
        named = sum(len(paths) for paths in exact_test_paths(args.root).values())
        print(f"PASS {named} `--exact` test references name existing ignored tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
