"""Unit and break tests for ARCH-005 cross-domain architecture boundary checks."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_architecture_boundaries as cab


def _make_clean_tree(root: Path) -> None:
    files = {
        "src/protocol/mod.rs": "pub struct Message;\n",
        "src/dnssec/mod.rs": "use crate::protocol::Message;\n",
        "src/cache/mod.rs": "use crate::protocol::Message;\n",
        "src/rpz/mod.rs": "use crate::protocol::Message;\n",
        "src/resolver/mod.rs": "use crate::cache;\n",
        "src/listener/mod.rs": "use crate::auth::catalog;\n",
        "src/auth/zone.rs": "use crate::protocol::Message;\n",
        "src/auth/zone_parser.rs": "use crate::protocol::Message;\n",
        "src/auth/zone_tree.rs": "use crate::protocol::Message;\n",
        "src/auth/engine.rs": "use crate::protocol::Message;\n",
        "src/auth/catalog.rs": "use crate::protocol::Message;\n",
        "src/bin/rdns_admin.rs": "fn main() {}\n",
        "mcp/rdns_mcp.py": "import urllib.request\n",
        "ui/src/main.tsx": "export const app = () => fetch('/api/v1/health');\n",
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


class ArchitectureBoundaryTests(unittest.TestCase):
    def test_real_repository_passes_all_domain_boundaries(self) -> None:
        self.assertEqual(cab.find_violations(REPO_ROOT), [])

    def test_break_protocol_depending_on_api_or_sqlx_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_clean_tree(root)
            (root / "src/protocol/mod.rs").write_text("use crate::api::zones;\n", encoding="utf-8")
            violations = cab.find_violations(root)
            self.assertEqual(len(violations), 1)
            self.assertIn("[protocol]", violations[0])

    def test_break_listener_or_auth_core_depending_on_sqlx_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_clean_tree(root)
            (root / "src/listener/mod.rs").write_text("use sqlx::PgPool;\n", encoding="utf-8")
            (root / "src/auth/engine.rs").write_text("use crate::api::error;\n", encoding="utf-8")
            violations = cab.find_violations(root)
            self.assertEqual(len(violations), 2)
            self.assertTrue(any("[listener]" in v for v in violations))
            self.assertTrue(any("[auth_core]" in v for v in violations))

    def test_break_cli_mcp_ui_database_driver_import_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_clean_tree(root)
            (root / "src/bin/rdns_admin.rs").write_text("use sqlx::PgPool;\n", encoding="utf-8")
            (root / "mcp/rdns_mcp.py").write_text("import psycopg2\n", encoding="utf-8")
            (root / "ui/src/main.tsx").write_text("const u = 'postgres://localhost/db';\n", encoding="utf-8")
            violations = cab.find_violations(root)
            self.assertEqual(len(violations), 3)
            self.assertTrue(any("[cli]" in v for v in violations))
            self.assertTrue(any("[mcp]" in v for v in violations))
            self.assertTrue(any("[ui]" in v for v in violations))


if __name__ == "__main__":
    unittest.main()
