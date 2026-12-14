#!/usr/bin/env python3
"""Reject management/storage dependencies from DNS protocol primitives."""
from __future__ import annotations

import re
import sys
from pathlib import Path

FORBIDDEN = re.compile(
    r"\b(?:crate::(?:api|auth|resolver|listener|ui|mcp)|"
    r"sqlx::|tokio_postgres::|postgres::)"
)


def find_violations(root: Path) -> list[str]:
    protocol_root = root / "src" / "protocol"
    if not protocol_root.is_dir():
        return [f"{protocol_root}: protocol source directory is missing"]

    violations: list[str] = []
    for source in sorted(protocol_root.rglob("*.rs")):
        for line_number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
            match = FORBIDDEN.search(line)
            if match:
                relative = source.relative_to(root)
                violations.append(f"{relative}:{line_number}: forbidden dependency `{match.group(0)}`")
    return violations


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    violations = find_violations(root)
    if violations:
        print("Architecture boundary violations:", file=sys.stderr)
        print("\n".join(violations), file=sys.stderr)
        return 1
    print("PASS protocol primitives have no API, persistence, resolver, listener, UI, or MCP dependencies")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
