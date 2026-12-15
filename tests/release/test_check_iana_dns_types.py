import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_iana_dns_types as iana  # noqa: E402


class CheckIanaDnsTypesTest(unittest.TestCase):
    def test_checker_passes_on_repository_snapshot(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_iana_dns_types.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("IANA DNS TYPE inventory: PASS", result.stdout)

    def test_checker_rejects_modified_xml_sha256(self) -> None:
        manifest = json.loads(iana.MANIFEST_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmpdir:
            tampered_xml = Path(tmpdir) / "dns-parameters.xml"
            tampered_xml.write_bytes(iana.XML_PATH.read_bytes() + b"\n<!-- drift -->\n")
            with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
                iana.registry_document(tampered_xml, manifest)

    def test_checker_rejects_registry_updated_date_mismatch(self) -> None:
        manifest = json.loads(iana.MANIFEST_PATH.read_text(encoding="utf-8"))
        manifest["registry_last_updated"] = "1999-01-01"
        with self.assertRaisesRegex(ValueError, "registry updated date differs"):
            iana.registry_document(iana.XML_PATH, manifest)

    def test_ci_workflow_enforces_iana_rrtype_checker(self) -> None:
        ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/check_iana_dns_types.py", ci_text)


if __name__ == "__main__":
    unittest.main()
