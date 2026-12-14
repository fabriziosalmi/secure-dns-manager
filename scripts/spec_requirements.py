"""Parse requirement IDs from SPECS.md.

SPECS.md defines requirements in two forms:

- statements: ``**AUTH-001 [T]:** ...`` where the bracket holds one or more
  comma-separated verification methods (T, I, A, D or V);
- catalog rows: ``| MGMT-001 | B0 | ...`` in the management operation
  catalog, where the second column holds the target increment.

Both forms are requirements. Release and ledger gates must account for both.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

STATEMENT_RE = re.compile(r"^\*\*([A-Z]+-\d{3}) \[([A-Z](?:,[A-Z])*)\]:\*\*", re.MULTILINE)
CATALOG_ROW_RE = re.compile(r"^\| ([A-Z]+-\d{3}) \| (B\d) \|", re.MULTILINE)


class SpecError(ValueError):
    pass


@dataclass(frozen=True)
class Requirement:
    id: str
    method: str | None
    increment: str | None


def parse_requirements(source: str) -> list[Requirement]:
    positioned = [(m.start(), Requirement(m.group(1), m.group(2), None)) for m in STATEMENT_RE.finditer(source)]
    positioned += [(m.start(), Requirement(m.group(1), None, m.group(2))) for m in CATALOG_ROW_RE.finditer(source)]
    found = [requirement for _, requirement in sorted(positioned, key=lambda item: item[0])]
    ids = [requirement.id for requirement in found]
    duplicates = sorted({rid for rid in ids if ids.count(rid) > 1})
    if not found:
        raise SpecError("specification has no requirement IDs")
    if duplicates:
        raise SpecError(f"specification defines requirement IDs more than once: {', '.join(duplicates)}")
    return found


def load_requirements(spec_path: Path) -> list[Requirement]:
    try:
        source = spec_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SpecError(f"cannot read requirements specification {spec_path}: {exc}") from exc
    return parse_requirements(source)
