import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from io import BytesIO

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from check_release_evidence import validate_manifest  # noqa: E402


CANDIDATE = "a" * 40


class ReleaseEvidenceGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.spec = self.root / "SPECS.md"
        self.spec.write_text(
            "**SYS-001 [I]:** release evidence\n"
            "**SYS-002 [T]:** release gate\n"
            "**AUTH-001 [T]:** DNS behavior\n",
            encoding="utf-8",
        )
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()
        content = b"verification log from candidate"
        (self.artifacts / "sys-001.log").write_bytes(content)
        (self.artifacts / "sys-002.log").write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        self.manifest = {
            "schema_version": 1,
            "product": "Secure DNS Manager",
            "version": "0.1.0",
            "release_increment": "B0",
            "highest_fully_accepted_increment": "none",
            "candidate_commit": CANDIDATE,
            "required_requirement_ids": ["SYS-001", "SYS-002"],
            "incomplete_requirements": [
                {"id": "AUTH-001", "disposition": "Open; retained as a release limitation."}
            ],
            "evidence": [
                {
                    "requirement_id": req_id,
                    "result": "PASS",
                    "candidate_commit": CANDIDATE,
                    "artifact": {"path": filename, "sha256": digest},
                }
                for req_id, filename in (
                    ("SYS-001", "sys-001.log"),
                    ("SYS-002", "sys-002.log"),
                )
            ],
        }

    def tearDown(self):
        self.temp.cleanup()

    def errors(self):
        return validate_manifest(
            self.manifest,
            spec_path=self.spec,
            artifact_root=self.artifacts,
            candidate_commit=CANDIDATE,
            release_version="0.1.0",
        )

    def test_accepts_complete_candidate_scoped_manifest(self):
        self.assertEqual([], self.errors())

    def test_rejects_required_requirement_without_evidence(self):
        self.manifest["evidence"] = [item for item in self.manifest["evidence"] if item["requirement_id"] != "SYS-002"]
        self.assertTrue(any("SYS-002 has no evidence" in error for error in self.errors()))

    def test_rejects_evidence_from_another_candidate(self):
        self.manifest["evidence"][0]["candidate_commit"] = "b" * 40
        self.assertTrue(any("evidence for SYS-001 is not for the candidate commit" in error for error in self.errors()))

    def test_rejects_unaccounted_requirement_id(self):
        self.manifest["incomplete_requirements"] = []
        self.assertTrue(any("AUTH-001" in error for error in self.errors()))

    def test_rejects_modified_retained_artifact(self):
        (self.artifacts / "sys-001.log").write_text("changed", encoding="utf-8")
        self.assertTrue(any("SYS-001 artifact SHA-256 mismatch" in error for error in self.errors()))

    def test_rejects_unaccounted_catalog_row_requirement(self):
        self.spec.write_text(
            self.spec.read_text(encoding="utf-8")
            + "\n| ID | Increment | REST operation |\n|---|---|---|\n"
            + "| MGMT-001 | B0 | `GET /api/v1/capabilities` |\n",
            encoding="utf-8",
        )
        self.assertTrue(any("MGMT-001" in error for error in self.errors()))

    def test_rejects_artifact_path_traversal(self):
        self.manifest["evidence"][0]["artifact"]["path"] = "../outside.log"
        self.assertTrue(any("safe relative path" in error for error in self.errors()))

    def test_rejects_empty_required_set(self):
        self.manifest["required_requirement_ids"] = []
        self.assertTrue(any("must be a non-empty array" in error for error in self.errors()))

    def test_rejects_manifest_for_another_release_version(self):
        self.assertTrue(any("version does not match" in error for error in validate_manifest(
            self.manifest,
            spec_path=self.spec,
            artifact_root=self.artifacts,
            candidate_commit=CANDIDATE,
            release_version="0.2.0",
        )))

    def test_release_preflight_accepts_bound_bundle_without_tagging(self):
        source_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            repo = temp / "repo"
            (repo / "freebsd").mkdir(parents=True)
            (repo / "scripts").mkdir()
            (repo / "freebsd/release.sh").write_bytes((source_root / "freebsd/release.sh").read_bytes())
            for script in ("check_release_evidence.py", "spec_requirements.py"):
                (repo / "scripts" / script).write_bytes((source_root / "scripts" / script).read_bytes())
            (repo / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
            (repo / "README.md").write_text("test fixture", encoding="utf-8")
            (repo / "LICENSE").write_text("test fixture", encoding="utf-8")
            (repo / "SPECS.md").write_text(
                "**SYS-001 [I]:** release evidence\n"
                "**SYS-002 [T]:** release gate\n"
                "**AUTH-001 [T]:** DNS behavior\n",
                encoding="utf-8",
            )
            (repo / "Cargo.toml").write_text('[package]\nname = "fixture"\nversion = "1.2.3"\n', encoding="utf-8")
            for command in (
                ["git", "init", "-q"],
                ["git", "config", "user.name", "Release Test"],
                ["git", "config", "user.email", "release-test@example.invalid"],
                ["git", "add", ".gitignore", "README.md", "LICENSE", "SPECS.md", "Cargo.toml", "freebsd/release.sh", "scripts/check_release_evidence.py", "scripts/spec_requirements.py"],
                ["git", "commit", "-qm", "test fixture"],
            ):
                subprocess.run(command, cwd=repo, check=True)
            candidate = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

            evidence_hash = hashlib.sha256(b"test fixture").hexdigest()
            manifest = {
                "schema_version": 1,
                "product": "Secure DNS Manager",
                "version": "1.2.3",
                "release_increment": "B0",
                "highest_fully_accepted_increment": "none",
                "candidate_commit": candidate,
                "required_requirement_ids": ["SYS-001", "SYS-002"],
                "incomplete_requirements": [
                    {"id": "AUTH-001", "disposition": "Open in this structural test fixture."}
                ],
                "evidence": [
                    {
                        "requirement_id": req_id,
                        "result": "PASS",
                        "candidate_commit": candidate,
                        "artifact": {"path": "README.md", "sha256": evidence_hash},
                    }
                    for req_id in ("SYS-001", "SYS-002")
                ],
            }
            manifest_path = temp / "release-evidence.json"
            manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode()
            manifest_path.write_bytes(manifest_bytes)

            machine = subprocess.check_output(["uname", "-m"], text=True).strip()
            stage = f"rdns-1.2.3-freebsd-15-{machine}"
            output_dir = temp / "output"
            output_dir.mkdir()
            rdns = b"synthetic rdns binary"
            control = b"synthetic rdns-control binary"
            rdns_hash = hashlib.sha256(rdns).hexdigest()
            control_hash = hashlib.sha256(control).hexdigest()
            manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
            build_info = (
                "version=1.2.3\n"
                f"target=freebsd-15-{machine}\n"
                f"candidate_commit={candidate}\n"
                f"release_manifest_sha256={manifest_hash}\n"
                f"rdns_sha256={rdns_hash}\n"
                f"rdns_control_sha256={control_hash}\n"
            ).encode()
            members = {
                "rdns": rdns,
                "rdns-control": control,
                "rdns.toml.example": b"fixture config",
                "rdns.rc": b"fixture rc script",
                "LICENSE": b"test fixture",
                "README.md": b"test fixture",
                "release-status.json": manifest_bytes,
                "BUILD-INFO.txt": build_info,
            }
            tarball = output_dir / f"{stage}.tar.xz"
            with tarfile.open(tarball, "w:xz") as archive:
                for name, data in members.items():
                    item = tarfile.TarInfo(f"{stage}/{name}")
                    item.size = len(data)
                    archive.addfile(item, BytesIO(data))
            tarball_hash = hashlib.sha256(tarball.read_bytes()).hexdigest()
            (output_dir / f"{stage}.tar.xz.sha256").write_text(
                f"{tarball_hash} *{tarball.name}\n", encoding="utf-8"
            )

            mock_bin = temp / "bin"
            mock_bin.mkdir()
            freebsd_version = mock_bin / "freebsd-version"
            freebsd_version.write_text("#!/bin/sh\nprintf '15.0-RELEASE\\n'\n", encoding="utf-8")
            freebsd_version.chmod(0o755)
            # FreeBSD's `sha256 -q [file]` (stdin without a file); Linux has
            # no such command, so the simulated host provides it.
            sha256_tool = mock_bin / "sha256"
            sha256_tool.write_text(
                "#!" + sys.executable + "\n"
                "import hashlib, sys\n"
                "args = [a for a in sys.argv[1:] if a != '-q']\n"
                "data = open(args[0], 'rb').read() if args else sys.stdin.buffer.read()\n"
                "print(hashlib.sha256(data).hexdigest())\n",
                encoding="utf-8",
            )
            sha256_tool.chmod(0o755)
            env = os.environ.copy()
            env.update(
                {
                    "PATH": f"{mock_bin}:{env['PATH']}",
                    "RDNS_RELEASE_EVIDENCE": str(manifest_path),
                    "RDNS_RELEASE_OUTPUTDIR": str(output_dir),
                    "RDNS_RELEASE_VALIDATE_ONLY": "1",
                }
            )
            result = subprocess.run(
                ["sh", "freebsd/release.sh", "1.2.3"],
                cwd=repo,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stdout)
            self.assertIn("PASS release preflight", result.stdout)
            self.assertEqual("", subprocess.check_output(["git", "tag", "--list"], cwd=repo, text=True))

            members["rdns"] = b"tampered binary content"
            with tarfile.open(tarball, "w:xz") as archive:
                for name, data in members.items():
                    item = tarfile.TarInfo(f"{stage}/{name}")
                    item.size = len(data)
                    archive.addfile(item, BytesIO(data))
            tarball_hash = hashlib.sha256(tarball.read_bytes()).hexdigest()
            (output_dir / f"{stage}.tar.xz.sha256").write_text(
                f"{tarball_hash} *{tarball.name}\n", encoding="utf-8"
            )
            result = subprocess.run(
                ["sh", "freebsd/release.sh", "1.2.3"],
                cwd=repo,
                env=env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                check=False,
            )
            self.assertNotEqual(0, result.returncode, result.stdout)
            self.assertIn("Packaged rdns hash does not match build metadata", result.stdout)
            self.assertEqual("", subprocess.check_output(["git", "tag", "--list"], cwd=repo, text=True))

    def test_waiver_gate_accepts_valid_approved_waiver_and_rejects_expired_or_unapproved(self):
        import datetime

        as_of = datetime.date(2026, 12, 14)
        self.manifest["evidence"] = [item for item in self.manifest["evidence"] if item["requirement_id"] != "SYS-002"]
        valid_waiver = {
            "id": "SYS-002",
            "reason": "Hardware lab runner unavailable during emergency patch",
            "risk": "No automated benchmark verification on patch release",
            "compensating_control": "Manual load verification on staging host",
            "approver": "fabriziosalmi",
            "expires_at": "2027-01-15",
            "release": "0.1.0",
        }
        self.manifest["waivers"] = [valid_waiver]
        self.assertEqual(
            [],
            validate_manifest(
                self.manifest,
                spec_path=self.spec,
                artifact_root=self.artifacts,
                candidate_commit=CANDIDATE,
                release_version="0.1.0",
                as_of_date=as_of,
            ),
        )

        # Expired waiver fails closed.
        self.manifest["waivers"] = [{**valid_waiver, "expires_at": "2026-12-01"}]
        expired_errors = validate_manifest(
            self.manifest,
            spec_path=self.spec,
            artifact_root=self.artifacts,
            candidate_commit=CANDIDATE,
            release_version="0.1.0",
            as_of_date=as_of,
        )
        self.assertTrue(any("expired" in err for err in expired_errors), expired_errors)

        # Missing approver fails closed.
        self.manifest["waivers"] = [{**valid_waiver, "approver": ""}]
        unapproved_errors = validate_manifest(
            self.manifest,
            spec_path=self.spec,
            artifact_root=self.artifacts,
            candidate_commit=CANDIDATE,
            release_version="0.1.0",
            as_of_date=as_of,
        )
        self.assertTrue(any("approver" in err for err in unapproved_errors), unapproved_errors)

        # Waiver scoped to another release fails closed.
        self.manifest["waivers"] = [{**valid_waiver, "release": "0.0.9"}]
        wrong_release_errors = validate_manifest(
            self.manifest,
            spec_path=self.spec,
            artifact_root=self.artifacts,
            candidate_commit=CANDIDATE,
            release_version="0.1.0",
            as_of_date=as_of,
        )
        self.assertTrue(any("scoped to release" in err for err in wrong_release_errors), wrong_release_errors)


if __name__ == "__main__":
    unittest.main()
