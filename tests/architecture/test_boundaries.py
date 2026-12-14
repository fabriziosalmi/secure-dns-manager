import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from check_architecture_boundaries import find_violations  # noqa: E402


class ArchitectureBoundaryTests(unittest.TestCase):
    def test_repository_protocol_primitives_have_no_upper_layer_or_storage_dependencies(self):
        root = Path(__file__).resolve().parents[2]
        self.assertEqual([], find_violations(root))

    def test_break_fixture_detects_api_and_database_dependencies(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "src/protocol/message.rs"
            source.parent.mkdir(parents=True)
            source.write_text(
                "use crate::api::ApiState;\nuse sqlx::PgPool;\n",
                encoding="utf-8",
            )
            violations = find_violations(root)
            self.assertEqual(2, len(violations), violations)
            self.assertIn("crate::api", violations[0])
            self.assertIn("sqlx::", violations[1])

    def test_missing_protocol_module_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(1, len(find_violations(Path(temporary))))


if __name__ == "__main__":
    unittest.main()
