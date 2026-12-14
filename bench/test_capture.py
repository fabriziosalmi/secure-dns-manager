import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest


REPO = pathlib.Path(__file__).resolve().parents[1]
CAPTURE = pathlib.Path(__file__).with_name("capture.py")


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rdns-bench-capture-")
        self.root = pathlib.Path(self.temp.name)
        self.files = {
            "binary": self.root / "rdns",
            "config": self.root / "server.toml",
            "workload": self.root / "queries.txt",
            "output": self.root / "dnsperf.txt",
        }
        for key, content in {
            "binary": b"test binary bytes",
            "config": b"[server]\nmode='resolver'\n",
            "workload": b"example.test A\n",
            "output": b"Queries per second: 123\n",
        }.items():
            self.files[key].write_bytes(content)

    def tearDown(self):
        self.temp.cleanup()

    def run_capture(self, run_dir, *extra):
        command = [sys.executable, str(CAPTURE)]
        for key, path in self.files.items():
            command.extend((f"--{key}", str(path)))
        command.extend(("--run-dir", str(run_dir), "--command", "dnsperf fixture"))
        command.extend(extra)
        return subprocess.run(command, cwd=REPO, text=True, capture_output=True)

    def test_archives_output_and_hashes_on_explicit_dirty_capture(self):
        run_dir = self.root / "run"
        result = self.run_capture(
            run_dir, "--allow-dirty", "--environment", "clients=8",
            "--environment", "repetitions=5",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((run_dir / "manifest.json").read_text())
        self.assertTrue(manifest["source"]["git_dirty"])
        self.assertFalse(manifest["source"]["release_grade_source"])
        self.assertEqual(
            manifest["artifacts"]["binary"]["sha256"],
            hashlib.sha256(self.files["binary"].read_bytes()).hexdigest(),
        )
        archived = run_dir / "raw-output.txt"
        self.assertEqual(archived.read_bytes(), self.files["output"].read_bytes())
        self.assertEqual(
            manifest["benchmark"]["raw_output_archive_sha256"],
            hashlib.sha256(archived.read_bytes()).hexdigest(),
        )

    def test_refuses_dirty_checkout_by_default(self):
        result = self.run_capture(self.root / "run")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("checkout is dirty", result.stderr)

    def test_rejects_non_allowlisted_environment_name(self):
        result = self.run_capture(
            self.root / "run", "--allow-dirty", "--environment", "API_TOKEN=secret-value"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("allowlist", result.stderr)
        self.assertNotIn("secret-value", result.stderr)

    def test_refuses_to_overwrite_existing_run_directory(self):
        run_dir = self.root / "run"
        run_dir.mkdir()
        result = self.run_capture(run_dir, "--allow-dirty")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)


if __name__ == "__main__":
    unittest.main()
