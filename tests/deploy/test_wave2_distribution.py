#!/usr/bin/env python3
"""Static and security verification tests for Wave 2 release workflow and deployment packs."""

from __future__ import annotations

import re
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


if __name__ == "__main__":
    unittest.main()
