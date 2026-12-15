#!/usr/bin/env python3
"""Enforce cross-domain architecture boundaries across Rust, CLI, MCP, and UI (ARCH-005)."""
from __future__ import annotations

from dataclasses import dataclass
import re
import sys
from pathlib import Path


@dataclass(frozen=True)
class BoundaryRule:
    domain: str
    targets: tuple[str, ...]
    suffixes: tuple[str, ...]
    forbidden: re.Pattern[str]
    rationale: str


RULES: tuple[BoundaryRule, ...] = (
    BoundaryRule(
        domain="protocol",
        targets=("src/protocol",),
        suffixes=(".rs",),
        forbidden=re.compile(
            r"\b(?:crate::(?:api|auth|resolver|listener|rpz|cache|control|metrics|ui|mcp)|"
            r"sqlx::|tokio_postgres::|postgres::)"
        ),
        rationale="DNS protocol primitives must stay independent of server, storage, and management domains",
    ),
    BoundaryRule(
        domain="dnssec",
        targets=("src/dnssec",),
        suffixes=(".rs",),
        forbidden=re.compile(
            r"\b(?:crate::(?:api|auth|listener|control|metrics|ui|mcp)|"
            r"sqlx::|tokio_postgres::|postgres::)"
        ),
        rationale="DNSSEC validation primitives must not depend on listeners, persistence, or management API",
    ),
    BoundaryRule(
        domain="cache",
        targets=("src/cache",),
        suffixes=(".rs",),
        forbidden=re.compile(
            r"\b(?:crate::(?:api|auth|listener|control|ui|mcp)|"
            r"sqlx::|tokio_postgres::|postgres::)"
        ),
        rationale="In-memory DNS cache must not depend on persistence, listeners, or management API",
    ),
    BoundaryRule(
        domain="rpz",
        targets=("src/rpz",),
        suffixes=(".rs",),
        forbidden=re.compile(
            r"\b(?:crate::(?:api|auth|listener|control|ui|mcp)|"
            r"sqlx::|tokio_postgres::|postgres::)"
        ),
        rationale="RPZ policy engine must not depend on persistence, listeners, or management API",
    ),
    BoundaryRule(
        domain="resolver",
        targets=("src/resolver",),
        suffixes=(".rs",),
        forbidden=re.compile(
            r"\b(?:crate::(?:api|control|ui|mcp)|sqlx::|tokio_postgres::|postgres::)"
        ),
        rationale="Recursive resolver must stay independent of management API and database drivers",
    ),
    BoundaryRule(
        domain="listener",
        targets=("src/listener",),
        suffixes=(".rs",),
        forbidden=re.compile(
            r"\b(?:crate::auth::database|sqlx::|tokio_postgres::|postgres::)"
        ),
        rationale="DNS query listeners must answer from in-memory state with zero direct database access (ARCH-001)",
    ),
    BoundaryRule(
        domain="auth_core",
        targets=(
            "src/auth/zone.rs",
            "src/auth/zone_parser.rs",
            "src/auth/zone_tree.rs",
            "src/auth/engine.rs",
            "src/auth/catalog.rs",
        ),
        suffixes=(".rs",),
        forbidden=re.compile(
            r"\b(?:crate::(?:api|resolver|listener|control|ui|mcp)|"
            r"sqlx::|tokio_postgres::|postgres::)"
        ),
        rationale="Authoritative catalog and serving engine must isolate persistence to src/auth/database.rs",
    ),
    BoundaryRule(
        domain="cli",
        targets=("src/bin/rdns_admin.rs",),
        suffixes=(".rs",),
        forbidden=re.compile(
            r"\b(?:crate::auth::database|sqlx::|tokio_postgres::|postgres::)"
        ),
        rationale="rdns-admin CLI must communicate exclusively through the management REST API",
    ),
    BoundaryRule(
        domain="mcp",
        targets=("mcp/rdns_mcp.py",),
        suffixes=(".py",),
        forbidden=re.compile(
            r"\b(?:psycopg|psycopg2|asyncpg|pg8000|sqlite3)\b|postgres(?:ql)?://"
        ),
        rationale="MCP adapter must remain stdlib-only HTTP over REST API with zero database drivers",
    ),
    BoundaryRule(
        domain="ui",
        targets=("ui/src",),
        suffixes=(".ts", ".tsx"),
        forbidden=re.compile(
            r"\b(?:pg|postgres|psycopg|sqlx)\b|postgres(?:ql)?://"
        ),
        rationale="Web UI must talk exclusively to the management REST API with zero database access",
    ),
)


def _iter_files(root: Path, rule: BoundaryRule) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    missing: list[str] = []
    for rel in rule.targets:
        path = root / rel
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(
                sorted(p for p in path.rglob("*") if p.is_file() and p.suffix in rule.suffixes)
            )
        else:
            missing.append(f"{rule.domain}: expected boundary target missing: {rel}")
    return files, missing


def find_violations(root: Path) -> list[str]:
    violations: list[str] = []
    for rule in RULES:
        files, missing = _iter_files(root, rule)
        violations.extend(missing)
        for source in files:
            relative = source.relative_to(root)
            for line_number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
                match = rule.forbidden.search(line)
                if match:
                    violations.append(
                        f"[{rule.domain}] {relative}:{line_number}: forbidden dependency "
                        f"`{match.group(0)}` ({rule.rationale})"
                    )
    return violations


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    violations = find_violations(root)
    if violations:
        print("Architecture boundary violations:", file=sys.stderr)
        print("\n".join(violations), file=sys.stderr)
        return 1
    domains = ", ".join(rule.domain for rule in RULES)
    print(f"PASS ARCH-005 architecture boundaries verified across {len(RULES)} domains ({domains})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
