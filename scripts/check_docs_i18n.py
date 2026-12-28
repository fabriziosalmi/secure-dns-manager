#!/usr/bin/env python3
"""Verify documentation i18n page parity against the English root docs."""

from pathlib import Path
import sys

DOCS_ROOT = Path(__file__).resolve().parent.parent / "docs"
SUPPORTED_LOCALES = ("it",)


def main() -> int:
    en_pages = sorted(p.name for p in DOCS_ROOT.glob("*.md"))
    if not en_pages:
        print("ERROR: no English Markdown pages found in docs/", file=sys.stderr)
        return 1

    missing = []
    extra = []
    for locale in SUPPORTED_LOCALES:
        locale_dir = DOCS_ROOT / locale
        if not locale_dir.is_dir():
            missing.extend(f"{locale}/{name}" for name in en_pages)
            continue
        loc_pages = sorted(p.name for p in locale_dir.glob("*.md"))
        for name in en_pages:
            if name not in loc_pages:
                missing.append(f"{locale}/{name}")
        for name in loc_pages:
            if name not in en_pages:
                extra.append(f"{locale}/{name}")

    if missing or extra:
        if missing:
            print("Missing translations:", ", ".join(missing), file=sys.stderr)
        if extra:
            print("Orphan translations:", ", ".join(extra), file=sys.stderr)
        return 1

    print(f"docs i18n parity OK: {len(en_pages)} pages x {1 + len(SUPPORTED_LOCALES)} locales (en, {', '.join(SUPPORTED_LOCALES)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
