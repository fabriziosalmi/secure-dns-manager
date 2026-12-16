#!/usr/bin/env python3
"""Static and security verification tests for Wave 2 release workflow and deployment packs."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)
PINNED_SHA_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")


class Wave2DistributionTests(unittest.TestCase):
    def test_all_github_workflows_pin_every_action_by_40_char_sha(self) -> None:
        workflows_dir = REPO / ".github" / "workflows"
        workflows = sorted(workflows_dir.glob("*.yml"))
        self.assertGreaterEqual(len(workflows), 3, "expected ci.yml, pages.yml, and release.yml")
        for workflow in workflows:
            text = workflow.read_text(encoding="utf-8")
            # Validate YAML syntax first
            parsed = yaml.safe_load(text)
            self.assertIsInstance(parsed, dict, f"{workflow.name} must parse to a YAML mapping")
            uses = USES_RE.findall(text)
            self.assertTrue(uses, f"{workflow.name} must declare at least one action")
            for ref in uses:
                if ref.startswith("./"):
                    continue
                self.assertRegex(
                    ref,
                    PINNED_SHA_RE,
                    f"{workflow.name} action {ref!r} must be pinned by full 40-char commit SHA",
                )
            for job_name, job in (parsed.get("jobs") or {}).items():
                for idx, step in enumerate(job.get("steps") or []):
                    run_block = step.get("run") or ""
                    self.assertNotIn(
                        "${{ inputs.",
                        run_block,
                        f"{workflow.name} job {job_name} step {idx} must pass inputs via env, not inline in run:",
                    )

    def test_release_workflow_builds_multiarch_binaries_oci_sbom_slsa_and_checksums(self) -> None:
        release_path = REPO / ".github" / "workflows" / "release.yml"
        text = release_path.read_text(encoding="utf-8")
        workflow = yaml.safe_load(text)
        jobs = workflow["jobs"]
        self.assertIn("binaries", jobs)
        self.assertIn("oci", jobs)
        self.assertIn("oci-merge", jobs)
        self.assertIn("publish-release", jobs)
        self.assertIn("x86_64-unknown-linux-gnu", text)
        self.assertIn("aarch64-unknown-linux-gnu", text)
        self.assertIn("linux/amd64", text)
        self.assertIn("linux/arm64", text)
        self.assertIn("ubuntu-24.04-arm", text)
        self.assertIn("docker buildx imagetools create", text)
        self.assertIn("anchore/sbom-action@", text)
        self.assertIn("cyclonedx-json", text)
        self.assertIn("actions/attest-build-provenance@", text)
        self.assertIn("SHA256SUMS", text)
        self.assertIn("ghcr.io", text)

    def test_helm_chart_version_matches_cargo_and_enforces_hardening_defaults(self) -> None:
        cargo = tomllib.loads((REPO / "Cargo.toml").read_text(encoding="utf-8"))
        cargo_version = cargo["package"]["version"]

        chart_dir = REPO / "deploy" / "helm" / "rdns"
        chart = yaml.safe_load((chart_dir / "Chart.yaml").read_text(encoding="utf-8"))
        self.assertEqual(chart["apiVersion"], "v2")
        self.assertEqual(chart["appVersion"], cargo_version)

        values = yaml.safe_load((chart_dir / "values.yaml").read_text(encoding="utf-8"))
        self.assertEqual(values["image"]["tag"], cargo_version)
        self.assertFalse(values["serviceAccount"]["automountServiceAccountToken"])
        self.assertTrue(values["podSecurityContext"]["runAsNonRoot"])
        self.assertEqual(values["podSecurityContext"]["seccompProfile"]["type"], "RuntimeDefault")
        self.assertFalse(values["securityContext"]["allowPrivilegeEscalation"])
        self.assertTrue(values["securityContext"]["readOnlyRootFilesystem"])
        self.assertEqual(values["securityContext"]["capabilities"]["drop"], ["ALL"])
        self.assertTrue(values["existingSecret"], "secrets must come from an external Kubernetes Secret")
        self.assertTrue(values["podDisruptionBudget"]["enabled"])
        self.assertTrue(values["networkPolicy"]["enabled"])

        # Ensure values.yaml does not embed raw database URLs or API tokens
        values_raw = (chart_dir / "values.yaml").read_text(encoding="utf-8")
        self.assertNotIn("postgres://", values_raw)
        self.assertNotIn("postgresql://", values_raw)

        # Ensure deployment template enforces securityContext, probes, and read-only config
        deployment = (chart_dir / "templates" / "deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("automountServiceAccountToken:", deployment)
        self.assertIn("podSecurityContext", deployment)
        self.assertIn("securityContext", deployment)
        self.assertIn("livenessProbe:", deployment)
        self.assertIn("readinessProbe:", deployment)
        self.assertIn("terminationGracePeriodSeconds:", deployment)
        self.assertIn("defaultMode: 0444", deployment)

    def test_systemd_unit_retains_strict_hardening_directives(self) -> None:
        unit = (REPO / "dist" / "rdns.service").read_text(encoding="utf-8")
        for required in (
            "User=rdns",
            "Group=rdns",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
        ):
            self.assertIn(required, unit, f"dist/rdns.service missing {required}")

    def test_ui_release_build_enforces_third_party_and_font_license_notices(self) -> None:
        # UI-009: release UI build must ship and verify THIRD_PARTY_NOTICES.md,
        # LICENSE-SECURE-PROXY-MANAGER, and OFL font notices inside the container build.
        ui_dir = REPO / "ui"
        dockerfile = (ui_dir / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("npm run build", dockerfile)
        pkg = json.loads((ui_dir / "package.json").read_text(encoding="utf-8"))
        self.assertIn("node tests/shipped-notices.mjs", pkg["scripts"]["build"])
        self.assertTrue((ui_dir / "THIRD_PARTY_NOTICES.md").is_file())
        self.assertTrue((ui_dir / "LICENSE-SECURE-PROXY-MANAGER").is_file())
        font_dirs = [p for p in (ui_dir / "public" / "fonts").iterdir() if p.is_dir()]
        self.assertTrue(font_dirs, "expected bundled font directories")
        for font_dir in font_dirs:
            self.assertTrue((font_dir / "OFL.txt").is_file(), f"missing OFL.txt in {font_dir}")

    def test_backup_and_restore_scripts_enforce_syntax_checksums_and_no_cli_credentials(self) -> None:
        # IO-005: shipped backup/restore scripts must pass sh -n, reject URL credentials
        # in CLI args, and fail closed when the SHA-256 sidecar is missing or tampered.
        backup_sh = REPO / "deploy" / "scripts" / "backup-postgres.sh"
        restore_sh = REPO / "deploy" / "scripts" / "restore-postgres.sh"
        for script in (backup_sh, restore_sh):
            self.assertTrue(script.is_file(), f"missing {script}")
            syntax = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)
            help_res = subprocess.run(["sh", str(script), "--help"], capture_output=True, text=True)
            self.assertEqual(help_res.returncode, 0, help_res.stderr)
            self.assertIn("Consistency boundary", help_res.stdout)

        # Reject postgres:// URL in arguments.
        bad_backup = subprocess.run(
            ["sh", str(backup_sh), "postgres://user:pass@host/db"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(bad_backup.returncode, 0)
        self.assertIn("credentials", bad_backup.stderr)

        # Restore must fail closed on missing or tampered SHA-256 sidecar before calling pg_restore.
        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "sample.dump"
            dump.write_bytes(b"PGDMP-test")
            missing_hash = subprocess.run(
                ["sh", str(restore_sh), str(dump), "rdns_restore"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(missing_hash.returncode, 0)
            self.assertIn("sidecar not found", missing_hash.stderr)

            (Path(tmp) / "sample.dump.sha256").write_text(
                "0" * 64 + "  sample.dump\n", encoding="utf-8"
            )
            bad_hash = subprocess.run(
                ["sh", str(restore_sh), str(dump), "rdns_restore"],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_hash.returncode, 0)

    def test_sys001_release_manifest_generation_and_archive_bundling(self) -> None:
        # SYS-001: release artifacts must bundle a verified release-evidence.json
        # declaring highest_fully_accepted_increment and every incomplete requirement ID.
        release_text = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/build_release_manifest.py", release_text)
        self.assertIn("scripts/check_release_evidence.py", release_text)
        self.assertIn("$stage/evidence/release-evidence.json", release_text)

        commit = subprocess.check_output(
            ["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True
        ).strip()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "evidence"
            gen = subprocess.run(
                [
                    "python3",
                    str(REPO / "scripts" / "build_release_manifest.py"),
                    "--output-dir",
                    str(out_dir),
                    "--candidate-commit",
                    commit,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)
            manifest_path = out_dir / "release-evidence.json"
            index_path = out_dir / "evidence-index.json"
            self.assertTrue(manifest_path.is_file())
            self.assertTrue(index_path.is_file())

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertIn(manifest["highest_fully_accepted_increment"], {"none", "B0", "B1", "B2", "B3"})
            self.assertEqual(manifest["candidate_commit"], commit)
            total = len(manifest["evidence"]) + len(manifest["incomplete_requirements"])
            self.assertEqual(total, 141, "manifest must account for all 141 SPECS.md requirements")
            for item in manifest["incomplete_requirements"]:
                self.assertTrue(item["id"])
                self.assertTrue(item["disposition"].strip())

            check = subprocess.run(
                [
                    "python3",
                    str(REPO / "scripts" / "check_release_evidence.py"),
                    "--manifest",
                    str(manifest_path),
                    "--spec",
                    str(REPO / "SPECS.md"),
                    "--artifact-root",
                    str(out_dir),
                    "--candidate-commit",
                    commit,
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(check.returncode, 0, check.stderr)
            self.assertIn("PASS release evidence", check.stdout)

    def test_sys002_release_gate_fails_closed_on_missing_or_tampered_evidence(self) -> None:
        # SYS-002 break-tests: release gate MUST fail when a required requirement
        # lacks passing candidate-scoped evidence, has a tampered hash, or is deferred.
        commit = subprocess.check_output(
            ["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True
        ).strip()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "evidence"
            subprocess.run(
                [
                    "python3",
                    str(REPO / "scripts" / "build_release_manifest.py"),
                    "--output-dir",
                    str(out_dir),
                    "--candidate-commit",
                    commit,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            manifest_path = out_dir / "release-evidence.json"
            original = json.loads(manifest_path.read_text(encoding="utf-8"))

            def run_gate(mutated: dict, check_commit: str = commit) -> subprocess.CompletedProcess[str]:
                p = out_dir / "mutated.json"
                p.write_text(json.dumps(mutated, indent=2), encoding="utf-8")
                return subprocess.run(
                    [
                        "python3",
                        str(REPO / "scripts" / "check_release_evidence.py"),
                        "--manifest",
                        str(p),
                        "--spec",
                        str(REPO / "SPECS.md"),
                        "--artifact-root",
                        str(out_dir),
                        "--candidate-commit",
                        check_commit,
                    ],
                    capture_output=True,
                    text=True,
                )

            # 1. Missing evidence for a required requirement fails closed.
            missing = json.loads(json.dumps(original))
            missing["evidence"] = missing["evidence"][1:]
            r1 = run_gate(missing)
            self.assertNotEqual(r1.returncode, 0)
            self.assertIn("missing from both evidence and incomplete", r1.stderr)

            # 2. Required requirement marked FAIL fails closed.
            failed = json.loads(json.dumps(original))
            failed["evidence"][0]["result"] = "FAIL"
            r2 = run_gate(failed)
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("result is not PASS", r2.stderr)

            # 3. Mismatched candidate commit fails closed.
            wrong_commit = ("0" if commit[0] != "0" else "1") + commit[1:]
            r3 = run_gate(original, check_commit=wrong_commit)
            self.assertNotEqual(r3.returncode, 0)
            self.assertIn("does not match the release candidate commit", r3.stderr)

            # 4. Tampered artifact SHA-256 fails closed.
            tampered = json.loads(json.dumps(original))
            h = tampered["evidence"][0]["artifact"]["sha256"]
            tampered["evidence"][0]["artifact"]["sha256"] = ("0" if h[0] != "0" else "1") + h[1:]
            r4 = run_gate(tampered)
            self.assertNotEqual(r4.returncode, 0)
            self.assertIn("SHA-256 mismatch", r4.stderr)

            # 5. Required requirement deferred without a valid waiver fails closed.
            deferred = json.loads(json.dumps(original))
            req_id = deferred["evidence"].pop(0)["requirement_id"]
            deferred["incomplete_requirements"].append(
                {"id": req_id, "disposition": "deferred without waiver"}
            )
            r5 = run_gate(deferred)
            self.assertNotEqual(r5.returncode, 0)
            self.assertIn("required requirements cannot be deferred", r5.stderr)


if __name__ == "__main__":
    import sys

    harness_pass = "--harness-pass" in sys.argv
    argv = [arg for arg in sys.argv if arg != "--harness-pass"]
    result = unittest.main(argv=argv, exit=False).result
    if result.wasSuccessful():
        if harness_pass:
            print("PASS UI-009 release UI build verifies THIRD_PARTY_NOTICES.md, MIT notice, and OFL font licenses")
            print("PASS IO-005 shipped backup/restore scripts enforce MVCC boundary, SHA-256 fail-closed verification, and no CLI credentials")
            print("PASS SYS-001 release artifacts generate and bundle validated release-evidence.json with increment and incomplete requirement dispositions")
            print("PASS SYS-002 release gate fails closed on missing, failing, stale-commit, tampered-SHA256, or unwaived deferred required evidence")
        sys.exit(0)
    sys.exit(1)
