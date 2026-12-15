#!/usr/bin/env python3
"""Run exact-source DNS benchmarks on a Docker-internal, deterministic fixture."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
HARNESS = Path(__file__).resolve().parent
COMPOSE = HARNESS / "compose.yml"
SERVER_IMAGE = "rdns-benchmark-server"
TOOLS_IMAGE = "rdns-benchmark-tools"
DEFAULT_UDP_INFLIGHT_LIMIT = 4096
MAX_UDP_INFLIGHT_LIMIT = 8192
PROFILE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("authoritative-udp", "authority", "udp"),
    ("authoritative-tcp", "authority", "tcp"),
    ("recursive-cache-hit", "resolver", "udp"),
    ("recursive-cache-hit", "unbound", "udp"),
    ("recursive-cache-miss-forwarded", "resolver", "udp"),
    ("recursive-cache-miss-forwarded", "unbound", "udp"),
)


def select_profile_specs(profile_set: str) -> list[tuple[str, str, str]]:
    if profile_set == "all":
        return list(PROFILE_SPECS)
    if profile_set == "rdns-recursive":
        return [
            spec for spec in PROFILE_SPECS
            if spec[0].startswith("recursive-") and spec[1] == "resolver"
        ]
    if profile_set == "smoke":
        return [
            ("authoritative-udp", "authority", "udp"),
            ("authoritative-tcp", "authority", "tcp"),
            ("recursive-cache-hit", "resolver", "udp"),
        ]
    raise ValueError(f"unsupported profile set: {profile_set}")


def compose_services(profile_set: str) -> list[str]:
    services = ["authority", "resolver"]
    if profile_set == "all":
        services.append("unbound")
    elif profile_set not in ("rdns-recursive", "smoke"):
        raise ValueError(f"unsupported profile set: {profile_set}")
    services.append("loadgen")
    return services


def check_benchmark_host(system_name: str, reject_developer_host: bool) -> str | None:
    """PERF-004: reject non-Linux developer workstations when pinned runner mode is required."""
    if reject_developer_host and system_name.lower() != "linux":
        return (
            f"refusing benchmark on developer host OS {system_name!r}; "
            "run on a dedicated Linux benchmark runner"
        )
    return None


def interleaved_candidate_baseline_schedule(repetitions: int) -> list[str]:
    """PERF-003: balanced ABBA/BAAB schedule for interleaving baseline vs candidate builds."""
    if repetitions < 4 or repetitions % 4:
        raise ValueError("interleaved candidate/baseline comparison requires repetitions in multiples of four")
    schedule: list[str] = []
    for block in range(repetitions // 4):
        schedule.extend(
            ("baseline", "candidate", "candidate", "baseline")
            if block % 2 == 0
            else ("candidate", "baseline", "baseline", "candidate")
        )
    return schedule


def _kernel_flavor(host: dict[str, object]) -> str:
    raw = str(host.get("container_kernel") or host.get("release") or "").lower()
    for suffix in ("-aws", "-azure", "-gcp", "-generic", "-cloud"):
        if suffix in raw:
            return suffix.lstrip("-")
    return ""


def _paired_unbound_control_key(profile_key: str) -> str | None:
    parts = profile_key.split("/")
    if len(parts) == 3 and parts[1] == "resolver":
        return f"{parts[0]}/unbound/{parts[2]}"
    return None


def compare_manifests(
    baseline: dict[str, object],
    candidate: dict[str, object],
    *,
    max_qps_regression_pct: float = 10.0,
    max_p99_regression_pct: float = 25.0,
    sigma_floor: float = 2.0,
) -> list[str]:
    """PERF-005: variance-aware and control-normalized regression check between manifests."""
    errors: list[str] = []
    for label, manifest in (("baseline", baseline), ("candidate", candidate)):
        if manifest.get("status") != "passed":
            errors.append(f"{label} manifest status is {manifest.get('status')!r}, not 'passed'")
    base_host = baseline.get("host") if isinstance(baseline.get("host"), dict) else {}
    cand_host = candidate.get("host") if isinstance(candidate.get("host"), dict) else {}
    for field in ("system", "machine"):
        if base_host.get(field) != cand_host.get(field):
            errors.append(
                f"runner mismatch on host.{field}: baseline={base_host.get(field)!r} "
                f"vs candidate={cand_host.get(field)!r}"
            )
    base_summary = baseline.get("summary") if isinstance(baseline.get("summary"), dict) else {}
    cand_summary = candidate.get("summary") if isinstance(candidate.get("summary"), dict) else {}
    shared = sorted(set(base_summary) & set(cand_summary))
    if not shared:
        errors.append("no shared benchmark profiles found between baseline and candidate manifests")
        return errors

    base_flavor = _kernel_flavor(base_host)
    cand_flavor = _kernel_flavor(cand_host)
    host_flavor_shifted = bool(base_flavor and cand_flavor and base_flavor != cand_flavor)

    for key in shared:
        parts = key.split("/")
        # The immutable pinned Unbound container serves as the same-host control;
        # cloud runner shifts on Unbound alone are not rDNS code regressions.
        if len(parts) == 3 and parts[1] == "unbound":
            continue
        b = base_summary[key]
        c = cand_summary[key]
        base_qps = float(b.get("qps_median", 0.0))
        cand_qps = float(c.get("qps_median", 0.0))
        base_sd = float(b.get("qps_stdev", 0.0))
        cand_sd = float(c.get("qps_stdev", 0.0))
        combined_sd = (base_sd ** 2 + cand_sd ** 2) ** 0.5
        allowed_drop = max(base_qps * (max_qps_regression_pct / 100.0), sigma_floor * combined_sd)
        if base_qps > 0 and (base_qps - cand_qps) > allowed_drop:
            drop_pct = ((base_qps - cand_qps) / base_qps) * 100.0
            errors.append(
                f"{key}: QPS regression {base_qps:.1f} -> {cand_qps:.1f} (-{drop_pct:.1f}%, "
                f"exceeds variance-aware ceiling {allowed_drop:.1f} QPS)"
            )
        base_p99 = b.get("latency_p99_median_seconds")
        cand_p99 = c.get("latency_p99_median_seconds")
        if isinstance(base_p99, (int, float)) and isinstance(cand_p99, (int, float)) and base_p99 > 0:
            ctrl_key = _paired_unbound_control_key(key)
            ctrl_normalized = False
            if ctrl_key and ctrl_key in base_summary and ctrl_key in cand_summary:
                base_ctrl = base_summary[ctrl_key].get("latency_p99_median_seconds")
                cand_ctrl = cand_summary[ctrl_key].get("latency_p99_median_seconds")
                if (
                    isinstance(base_ctrl, (int, float))
                    and isinstance(cand_ctrl, (int, float))
                    and base_ctrl > 0
                    and cand_ctrl > 0
                ):
                    ctrl_scale = cand_ctrl / base_ctrl
                    if host_flavor_shifted or ctrl_scale > (1.0 + max_p99_regression_pct / 100.0):
                        ctrl_normalized = True
                        base_ratio = base_p99 / base_ctrl
                        cand_ratio = cand_p99 / cand_ctrl
                        allowed_ratio = base_ratio * (1.0 + max_p99_regression_pct / 100.0)
                        if cand_ratio > allowed_ratio and (cand_p99 - base_p99 * ctrl_scale) > 0.0002:
                            errors.append(
                                f"{key}: control-normalized p99 ratio vs unbound regressed "
                                f"{base_ratio:.2f}x -> {cand_ratio:.2f}x (ceiling {allowed_ratio:.2f}x; "
                                f"unbound shifted {base_ctrl * 1000:.3f} ms -> {cand_ctrl * 1000:.3f} ms)"
                            )
            if not ctrl_normalized:
                allowed_p99 = base_p99 * (1.0 + max_p99_regression_pct / 100.0)
                if cand_p99 > allowed_p99 and (cand_p99 - base_p99) > 0.0002:
                    errors.append(
                        f"{key}: p99 latency regression {base_p99 * 1000:.3f} ms -> "
                        f"{cand_p99 * 1000:.3f} ms (ceiling {allowed_p99 * 1000:.3f} ms)"
                    )
    return errors


def recursive_targets(profile_set: str) -> list[str]:
    return list(dict.fromkeys(
        target for profile, target, _transport in select_profile_specs(profile_set)
        if profile.startswith("recursive-")
    ))


def evaluate_saturation_gate(records: list[dict[str, object]]) -> dict[str, object]:
    samples = [record for record in records if record.get("stage") == "saturation"]
    if not samples:
        return {"status": "not_run", "sample_count": 0, "lossless_sample_count": 0}
    lossless = [
        sample for sample in samples
        if sample.get("load_outcome") == "lossless"
        and int(sample.get("queries_lost", 0)) == 0
        and not sample.get("validation_errors")
    ]
    return {
        "status": "passed" if len(lossless) == len(samples) else "failed",
        "sample_count": len(samples),
        "lossless_sample_count": len(lossless),
        "criteria": "every saturation sample has zero query loss and only NOERROR responses",
    }


def run(command: list[str], *, check: bool = True, cwd: Path = REPO, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(command, cwd=cwd, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if check and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(command)}\n{result.stdout}")
    return result


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_dnsperf(output: str, *, require_success: bool = True) -> dict[str, object]:
    def integer(label: str) -> int:
        match = re.search(rf"^[ \t]*{re.escape(label)}:[ \t]*(\d+)", output, re.MULTILINE)
        if not match:
            raise ValueError(f"dnsperf output has no '{label}' statistic")
        return int(match.group(1))

    sent = integer("Queries sent")
    completed = integer("Queries completed")
    lost = integer("Queries lost")
    qps_match = re.search(r"^[ \t]*Queries per second:[ \t]*([0-9.]+)", output, re.MULTILINE)
    average_match = re.search(r"^[ \t]*Average Latency \(s\):[ \t]*([0-9.]+)", output, re.MULTILINE)
    runtime_match = re.search(r"^[ \t]*Run time \(s\):[ \t]*([0-9.]+)", output, re.MULTILINE)
    if not qps_match or not average_match or not runtime_match:
        raise ValueError("dnsperf output is missing QPS, runtime, or average latency")
    codes_match = re.search(r"^[ \t]*Response codes:[ \t]*(.*)$", output, re.MULTILINE)
    if not codes_match:
        raise ValueError("dnsperf output is missing response-code statistics")
    codes = {name: int(count) for name, count in re.findall(r"([A-Z][A-Z0-9]+)\s+(\d+)", codes_match.group(1))}
    if require_success and (sent == 0 or completed != sent or lost != 0 or codes != {"NOERROR": completed}):
        raise ValueError(f"invalid benchmark sample: sent={sent}, completed={completed}, lost={lost}, codes={codes}")
    return {
        "queries_sent": sent,
        "queries_completed": completed,
        "queries_lost": lost,
        "response_codes": codes,
        "qps": float(qps_match.group(1)),
        "run_time_seconds": float(runtime_match.group(1)),
        "completed_qps": completed / float(runtime_match.group(1)) if float(runtime_match.group(1)) > 0 else 0.0,
        "average_latency_seconds": float(average_match.group(1)),
        "latency_percentiles_seconds": parse_histogram(output, completed),
    }


def inspect_dnsperf(
    output: str, returncode: int, *, require_histogram: bool = True, allow_loss: bool = False,
) -> tuple[dict[str, object], list[str]]:
    errors: list[str] = []
    if returncode:
        errors.append(f"dnsperf exited {returncode}")
    try:
        metrics = parse_dnsperf(output, require_success=False)
    except ValueError as error:
        metrics = {
            "queries_sent": 0,
            "queries_completed": 0,
            "queries_lost": 0,
            "response_codes": {},
            "qps": 0.0,
            "run_time_seconds": 0.0,
            "completed_qps": 0.0,
            "average_latency_seconds": 0.0,
            "latency_percentiles_seconds": None,
        }
        errors.append(str(error))
        return metrics, errors
    sent = int(metrics["queries_sent"])
    completed = int(metrics["queries_completed"])
    lost = int(metrics["queries_lost"])
    if sent == 0 or completed + lost != sent:
        errors.append(
            f"inconsistent query totals: sent={sent}, completed={completed}, lost={lost}"
        )
    if not allow_loss and lost:
        errors.append(f"query loss in lossless sample: sent={sent}, completed={completed}, lost={lost}")
    response_codes = metrics["response_codes"]
    response_total = sum(response_codes.values())
    if response_total != completed:
        errors.append(f"response-code totals do not match completed queries: codes={response_codes}, completed={completed}")
    if not allow_loss and response_codes != ({"NOERROR": completed} if completed else {}):
        errors.append(f"unexpected response codes: {metrics['response_codes']}")
    if require_histogram and completed and not metrics["latency_percentiles_seconds"]:
        errors.append("dnsperf did not produce a complete latency histogram")
    return metrics, errors


def parse_qps_caps(value: str) -> list[int]:
    try:
        caps = [int(item.strip()) for item in value.split(",")]
    except ValueError as error:
        raise argparse.ArgumentTypeError("QPS caps must be comma-separated positive integers") from error
    if not caps or any(cap < 1 for cap in caps) or len(set(caps)) != len(caps):
        raise argparse.ArgumentTypeError("QPS caps must be unique positive integers")
    return sorted(caps)


def parse_interleaved_inflight_limits(value: str) -> list[int]:
    try:
        limits = [int(item.strip()) for item in value.split(",")]
    except ValueError as error:
        raise argparse.ArgumentTypeError("UDP in-flight limits must be two comma-separated integers") from error
    if len(limits) != 2 or len(set(limits)) != 2:
        raise argparse.ArgumentTypeError("provide exactly two distinct UDP in-flight limits")
    if any(limit < 1 or limit > MAX_UDP_INFLIGHT_LIMIT for limit in limits):
        raise argparse.ArgumentTypeError(f"UDP in-flight limits must be within 1..{MAX_UDP_INFLIGHT_LIMIT}")
    return sorted(limits)


def interleaved_inflight_schedule(limits: list[int] | None, repetitions: int) -> list[int]:
    if limits is None:
        return [DEFAULT_UDP_INFLIGHT_LIMIT] * repetitions
    if len(limits) != 2 or limits[0] == limits[1]:
        raise ValueError("the interleaved matrix requires two distinct limits")
    if repetitions < 4 or repetitions % 4:
        raise ValueError("interleaved UDP in-flight comparison requires repetitions in multiples of four")
    first, second = sorted(limits)
    schedule: list[int] = []
    for block in range(repetitions // 4):
        schedule.extend((first, second, second, first) if block % 2 == 0 else (second, first, first, second))
    return schedule


def parse_histogram(output: str, completed: int) -> dict[str, float] | None:
    lines = output.splitlines()
    start = next((index + 1 for index, line in enumerate(lines) if "latency bucket (s)" in line.lower()), None)
    if start is None:
        return None
    buckets: list[tuple[float, int]] = []
    for line in lines[start:]:
        match = re.search(r"([0-9.]+)\s*(?:-|to)\s*([0-9.]+).*?(\d+)\s*$", line)
        if match:
            buckets.append((float(match.group(2)), int(match.group(3))))
        elif buckets and not line.strip():
            break
    total = sum(count for _, count in buckets)
    if not buckets or total == 0 or total != completed:
        return None
    result: dict[str, float] = {}
    for label, quantile in (("p50", 0.50), ("p95", 0.95), ("p99", 0.99)):
        threshold = quantile * total
        cumulative = 0
        for upper_seconds, count in buckets:
            cumulative += count
            if cumulative >= threshold:
                result[label] = upper_seconds
                break
    return result if len(result) == 3 else None


class StatsSampler:
    def __init__(self, container_id: str, destination: Path, context: dict[str, str]):
        self.container_id = container_id
        self.destination = destination
        self.context = context
        self.stop_event = threading.Event()
        self.thread = threading.Thread(target=self._sample, daemon=True)

    def __enter__(self) -> "StatsSampler":
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.stop_event.set()
        self.thread.join(timeout=4)

    def _sample(self) -> None:
        self.destination.parent.mkdir(parents=True, exist_ok=True)
        with self.destination.open("a", encoding="utf-8") as output:
            while not self.stop_event.is_set():
                stamp = datetime.now(timezone.utc).isoformat()
                result = run([
                    "docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}\t{{.MemUsage}}", self.container_id,
                ], check=False)
                values = result.stdout.strip().splitlines()
                if result.returncode == 0 and values:
                    cpu, _, memory = values[0].partition("\t")
                    output.write(f"{stamp}\t{self.context['profile']}\t{self.context['target']}\t{self.context['repetition']}\t{cpu}\t{memory}\n")
                    output.flush()
                self.stop_event.wait(1.0)


def docker_image_id(image: str) -> str:
    return run(["docker", "image", "inspect", "--format", "{{.Id}}", image]).stdout.strip()


def dockerfile_builder_spec(dockerfile: Path) -> tuple[str, str]:
    """Extract the builder stage FROM reference and cargo compile command from Dockerfile."""
    builder_ref: str | None = None
    compile_cmd = "cargo build --release --locked"
    for raw_line in dockerfile.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if builder_ref is None and line.upper().startswith("FROM "):
            tokens = line.split()
            if len(tokens) >= 2:
                builder_ref = tokens[1]
        elif line.upper().startswith("RUN ") and "cargo build" in line:
            compile_cmd = line[4:].strip()
    if not builder_ref:
        raise RuntimeError(f"could not determine builder image from {dockerfile}")
    return builder_ref, compile_cmd


def resolve_builder_image_id(reference: str) -> str:
    """Return local docker image ID when present, or the pinned @sha256 digest for BuildKit stages."""
    inspected = run(["docker", "image", "inspect", "--format", "{{.Id}}", reference], check=False)
    if inspected.returncode == 0 and inspected.stdout.strip():
        return inspected.stdout.strip()
    if "@sha256:" in reference:
        return "sha256:" + reference.split("@sha256:", 1)[1]
    raise RuntimeError(f"builder image {reference} is neither locally tagged nor pinned by @sha256 digest")


def extract_cargo_features(compile_command: str) -> list[str]:
    """Extract explicit Cargo feature flags from a Dockerfile build command (PERF-001)."""
    tokens = compile_command.split()
    features: list[str] = []
    idx = 0
    while idx < len(tokens):
        token = tokens[idx]
        if token == "--all-features":
            features.append("all-features")
        elif token == "--no-default-features":
            features.append("no-default-features")
        elif token == "--features" and idx + 1 < len(tokens):
            features.extend(part.strip() for part in tokens[idx + 1].split(",") if part.strip())
            idx += 1
        elif token.startswith("--features="):
            raw = token.split("=", 1)[1]
            features.extend(part.strip() for part in raw.split(",") if part.strip())
        idx += 1
    return features


def validate_manifest_completeness(manifest: dict[str, object]) -> list[str]:
    """Verify every required PERF-001 provenance field is present in a benchmark manifest."""
    missing: list[str] = []
    required_paths: tuple[tuple[str, ...], ...] = (
        ("source", "git_commit"),
        ("source", "git_dirty"),
        ("source", "cargo_lock_sha256"),
        ("tested_binary", "sha256"),
        ("host", "system"),
        ("host", "release"),
        ("host", "container_kernel"),
        ("host", "rustc"),
        ("host", "cargo"),
        ("container_images", "rdns", "image_id"),
        ("container_images", "rust_builder", "reference"),
        ("container_images", "rust_builder", "compile_command"),
        ("container_images", "rust_builder", "cargo_features"),
        ("settings",),
        ("harness_sha256",),
        ("source_artifact_sha256",),
        ("samples",),
        ("summary",),
    )
    for path in required_paths:
        node: object = manifest
        for key in path:
            if not isinstance(node, dict) or key not in node or node[key] is None:
                missing.append(".".join(path))
                break
            node = node[key]
    return missing


def allocate_internal_network(name: str) -> tuple[str, dict[str, str]]:
    # RFC 2544 reserves 198.18.0.0/15 for benchmarking. Try /24s in a
    # randomized order and let Docker's IPAM reject conflicts with live routes.
    candidates = list(ipaddress.ip_network("198.18.0.0/15").subnets(new_prefix=24))
    start = secrets.randbelow(len(candidates))
    for offset in range(len(candidates)):
        subnet = candidates[(start + offset) % len(candidates)]
        result = run(
            ["docker", "network", "create", "--internal", "--subnet", str(subnet), name],
            check=False,
        )
        if result.returncode == 0:
            base = int(subnet.network_address)
            addresses = {
                "RDNS_BENCH_AUTHORITY_IP": str(ipaddress.ip_address(base + 2)),
                "RDNS_BENCH_RESOLVER_IP": str(ipaddress.ip_address(base + 3)),
                "RDNS_BENCH_UNBOUND_IP": str(ipaddress.ip_address(base + 4)),
                "RDNS_BENCH_LOADGEN_IP": str(ipaddress.ip_address(base + 5)),
                "RDNS_BENCH_NETWORK_CIDR": str(subnet),
            }
            return str(subnet), addresses
        if "overlap" not in result.stdout.lower() and "pool" not in result.stdout.lower():
            raise RuntimeError(f"could not reserve isolated benchmark network {subnet}:\n{result.stdout}")
    raise RuntimeError("no available /24 subnet found in the RFC 2544 benchmark range 198.18.0.0/15")


def render_network_config(source: Path, destination: Path, replacements: dict[str, str]) -> None:
    content = source.read_text(encoding="utf-8")
    for marker, value in replacements.items():
        content = content.replace(marker, value)
    if "@@" in content:
        raise RuntimeError(f"unexpanded network placeholder in {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content, encoding="utf-8")


def tool_output(env: dict[str, str], project: str, *args: str) -> str:
    return run(["docker", "compose", "-p", project, "-f", str(COMPOSE), "exec", "-T", "loadgen", *args], env=env).stdout


def parse_resolver_stats(output: str) -> tuple[dict[str, int], str | None]:
    fields = {
        "cache.entries": "cache_entries",
        "cache.max_entries": "cache_max_entries",
        "cache.estimated_bytes": "cache_estimated_bytes",
        "cache.max_estimated_bytes": "cache_max_estimated_bytes",
        "cache.insertions": "cache_insertions",
        "cache.rejected_admissions": "cache_rejected_admissions",
        "cache.evictions": "cache_evictions",
        "udp.inflight_limit": "udp_inflight_limit",
        "udp.inflight_rejections_total": "udp_inflight_rejections_total",
        "udp.resolution_timeouts_total": "udp_resolution_timeouts_total",
    }
    values: dict[str, int] = {}
    for key, field in fields.items():
        match = re.search(rf"^{re.escape(key)}=(\d+)$", output, re.MULTILINE)
        if not match:
            return {}, f"rdns-control stats is missing {key}"
        values[field] = int(match.group(1))
    if values["cache_estimated_bytes"] > values["cache_max_estimated_bytes"]:
        return values, "cache estimated byte usage exceeds configured budget"
    if not 1 <= values["udp_inflight_limit"] <= 8192:
        return values, "reported UDP in-flight limit is outside the supported range"
    return values, None


def resolver_stats(compose: list[str], env: dict[str, str]) -> tuple[dict[str, int], str | None]:
    result = run([
        *compose, "exec", "-T", "resolver", "rdns-control", "--socket", "/tmp/rdns-bench-resolver.sock", "stats",
    ], check=False, env=env)
    if result.returncode:
        return {}, result.stdout.strip() or f"rdns-control exited {result.returncode}"
    return parse_resolver_stats(result.stdout)


def resolver_udp_counter_delta(
    before: dict[str, int], after: dict[str, int],
) -> tuple[dict[str, int], str | None]:
    pairs = (
        ("udp_inflight_rejections_total", "udp_inflight_rejections_delta"),
        ("udp_resolution_timeouts_total", "udp_resolution_timeouts_delta"),
    )
    values = {}
    for total_key, delta_key in pairs:
        if total_key not in before or total_key not in after:
            return {}, f"resolver stats are missing {total_key}"
        delta = after[total_key] - before[total_key]
        if delta < 0:
            return {}, f"resolver counter {total_key} reset during sample"
        values[delta_key] = delta
    return values, None


def parse_recursive_memory_snapshot(output: str) -> tuple[dict[str, int], str | None]:
    values: dict[str, int] = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) not in (2, 3) or not parts[1].isdigit():
            continue
        key, value = parts[:2]
        if key == "memory.current":
            values["cgroup_memory_current_bytes"] = int(value)
        elif key == "memory.peak":
            values["cgroup_memory_peak_bytes"] = int(value)
        elif key in ("anon", "file"):
            values[f"cgroup_memory_{key}_bytes"] = int(value)
        elif key in ("VmRSS:", "VmHWM:", "RssAnon:", "RssFile:"):
            values[key.rstrip(":").lower() + "_kib"] = int(value)
    required = {
        "cgroup_memory_current_bytes", "cgroup_memory_anon_bytes", "cgroup_memory_file_bytes",
        "vmrss_kib", "vmhwm_kib", "rssanon_kib", "rssfile_kib",
    }
    missing = required - values.keys()
    if missing:
        return values, "memory snapshot is missing " + ", ".join(sorted(missing))
    return values, None


def parse_udp_counters(output: str) -> tuple[dict[str, int], str | None]:
    """Parse per-network-namespace UDP counters from Linux /proc/net/snmp."""
    lines = [line.split() for line in output.splitlines()]
    for index, header in enumerate(lines[:-1]):
        if not header or header[0] != "Udp:":
            continue
        values = lines[index + 1]
        if not values or values[0] != "Udp:":
            return {}, "UDP counters have no matching value row"
        names = header[1:]
        raw_values = values[1:]
        if len(names) != len(raw_values):
            return {}, "UDP counter header/value column count differs"
        try:
            counters = {name: int(value) for name, value in zip(names, raw_values, strict=True)}
        except ValueError:
            return {}, "UDP counters contain a non-integer value"
        required = {"InDatagrams", "NoPorts", "InErrors", "OutDatagrams", "RcvbufErrors"}
        missing = required - counters.keys()
        if missing:
            return {}, "UDP counters are missing " + ", ".join(sorted(missing))
        return counters, None
    return {}, "UDP counter rows are missing"


def udp_counters(container_id: str) -> tuple[dict[str, int], str | None]:
    result = run(["docker", "exec", container_id, "cat", "/proc/net/snmp"], check=False)
    if result.returncode:
        return {}, result.stdout.strip() or f"reading UDP counters exited {result.returncode}"
    return parse_udp_counters(result.stdout)


def parse_udp_socket_counters(output: str, family: str) -> tuple[dict[str, dict[str, int]], str | None]:
    """Parse Linux /proc/net/udp{,6} per-socket receive-queue drop counters."""
    sockets: dict[str, dict[str, int]] = {}
    rows = output.splitlines()
    if not rows:
        return {}, f"{family} socket table is empty"
    for line in rows[1:]:
        fields = line.split()
        if not fields:
            continue
        # sl local_address rem_address st tx_queue:rx_queue tr:tm->when
        # retrnsmt uid timeout inode ref pointer drops
        if len(fields) < 13:
            return {}, f"{family} socket row has {len(fields)} fields; expected at least 13"
        try:
            local_address, inode_text = fields[1], fields[9]
            port = int(local_address.rsplit(":", 1)[1], 16)
            inode = int(inode_text)
            tx_queue, rx_queue = (int(value, 16) for value in fields[4].split(":", 1))
            drops = int(fields[12])
        except (IndexError, ValueError):
            return {}, f"{family} socket row has invalid address, queue, inode, or drop count"
        key = f"{family}:{inode}"
        sockets[key] = {
            "local_port": port,
            "tx_queue_bytes": tx_queue,
            "rx_queue_bytes": rx_queue,
            "drops": drops,
        }
    return sockets, None


def parse_udp_socket_snapshot(udp_output: str, udp6_output: str) -> tuple[dict[str, dict[str, int]], str | None]:
    v4, error = parse_udp_socket_counters(udp_output, "udp")
    if error:
        return {}, error
    v6, error = parse_udp_socket_counters(udp6_output, "udp6")
    if error:
        return {}, error
    overlap = v4.keys() & v6.keys()
    if overlap:
        return {}, "UDP socket inode keys overlap across address families"
    return {**v4, **v6}, None


def udp_socket_counter_delta(
    before: dict[str, dict[str, int]], after: dict[str, dict[str, int]],
) -> tuple[dict[str, object], str | None]:
    """Compare persistent socket inodes and retain socket churn explicitly."""
    matched = []
    for key in sorted(before.keys() & after.keys()):
        initial, final = before[key], after[key]
        drops = final["drops"] - initial["drops"]
        if drops < 0:
            return {}, f"UDP socket drop counter reset for {key}"
        matched.append({
            "family_inode": key,
            "local_port": final["local_port"],
            "drops_delta": drops,
            "rx_queue_bytes_before": initial["rx_queue_bytes"],
            "rx_queue_bytes_after": final["rx_queue_bytes"],
        })
    return {
        "matched_sockets": matched,
        "new_socket_count": len(after.keys() - before.keys()),
        "vanished_socket_count": len(before.keys() - after.keys()),
    }, None


def udp_socket_counters(container_id: str) -> tuple[dict[str, dict[str, int]], str | None]:
    result = run([
        "docker", "exec", container_id, "sh", "-c",
        "cat /proc/net/udp; printf '\\n--UDP6--\\n'; cat /proc/net/udp6",
    ], check=False)
    if result.returncode:
        return {}, result.stdout.strip() or f"reading UDP socket counters exited {result.returncode}"
    udp_output, separator, udp6_output = result.stdout.partition("--UDP6--")
    if not separator:
        return {}, "UDP socket output is missing the IPv4 or IPv6 table"
    return parse_udp_socket_snapshot(udp_output.strip(), udp6_output.strip())


def udp_counter_delta(before: dict[str, int], after: dict[str, int]) -> tuple[dict[str, int], str | None]:
    if before.keys() != after.keys():
        return {}, "UDP counter fields changed during sample"
    delta = {key: after[key] - before[key] for key in before}
    if any(value < 0 for value in delta.values()):
        return {}, "UDP counters reset during sample"
    return delta, None


def sample_udp_counters(
    containers: dict[str, str], target: str,
) -> tuple[dict[str, object], list[str]]:
    result: dict[str, object] = {}
    errors: list[str] = []
    roles = [("target", target), ("loadgen", "loadgen")]
    if target in ("resolver", "unbound"):
        roles.append(("upstream", "authority"))
    for role, service in roles:
        counters, error = udp_counters(containers[service])
        result[role] = counters
        if error:
            errors.append(f"{role} UDP counters: {error}")
    return result, errors


def sample_udp_socket_counters(
    containers: dict[str, str], target: str,
) -> tuple[dict[str, dict[str, dict[str, int]]], list[str]]:
    """Take endpoint snapshots; namespace counters remain the complete loss signal."""
    roles = [("target", target)]
    if target == "resolver":
        roles.append(("upstream", "authority"))
    result: dict[str, dict[str, dict[str, int]]] = {}
    errors: list[str] = []
    for role, service in roles:
        sockets, error = udp_socket_counters(containers[service])
        result[role] = sockets
        if error:
            errors.append(f"{role} UDP socket counters: {error}")
    return result, errors


def complete_udp_socket_counter_sample(
    before: dict[str, dict[str, dict[str, int]]],
    after: dict[str, dict[str, dict[str, int]]],
) -> tuple[dict[str, object], list[str]]:
    if before.keys() != after.keys():
        return {}, ["UDP socket counter roles changed during sample"]
    result: dict[str, object] = {}
    errors: list[str] = []
    for role in before:
        delta, error = udp_socket_counter_delta(before[role], after[role])
        if error:
            errors.append(f"{role} UDP socket counter delta: {error}")
            continue
        result[role] = {"before": before[role], "after": after[role], "delta": delta}
    return result, errors


def complete_udp_counter_sample(
    before: dict[str, object], after: dict[str, object],
) -> tuple[dict[str, object], list[str]]:
    completed: dict[str, object] = {}
    errors: list[str] = []
    if before.keys() != after.keys():
        return {}, ["UDP counter roles changed during sample"]
    for role in before:
        initial = before.get(role)
        final = after.get(role)
        if not isinstance(initial, dict) or not isinstance(final, dict):
            errors.append(f"{role} UDP counters unavailable for complete sample")
            continue
        delta, error = udp_counter_delta(initial, final)
        if error:
            errors.append(f"{role} UDP counter delta: {error}")
        else:
            completed[role] = {"before": initial, "after": final, "delta": delta}
    return completed, errors


def recursive_memory_snapshot(
    compose: list[str], env: dict[str, str], service: str = "resolver",
) -> tuple[dict[str, int], str | None]:
    command = (
        "printf 'memory.current '; cat /sys/fs/cgroup/memory.current; "
        "if [ -r /sys/fs/cgroup/memory.peak ]; then printf 'memory.peak '; cat /sys/fs/cgroup/memory.peak; fi; "
        "grep -E '^(anon|file) ' /sys/fs/cgroup/memory.stat; "
        "grep -E '^(VmRSS|VmHWM|RssAnon|RssFile):' /proc/1/status"
    )
    result = run([*compose, "exec", "-T", service, "sh", "-c", command], check=False, env=env)
    if result.returncode:
        return {}, result.stdout.strip() or f"{service} memory snapshot exited {result.returncode}"
    return parse_recursive_memory_snapshot(result.stdout)


def write_query_file(path: Path, labels: list[str]) -> None:
    path.write_text("".join(f"{label}.bench.example.com. A\n" for label in labels), encoding="ascii")


def wait_for_dns_service(
    compose: list[str], env: dict[str, str], service: str, recursive: bool,
) -> None:
    ready_deadline = time.monotonic() + 45
    last_output = "not attempted"
    while time.monotonic() < ready_deadline:
        attempt = run([
            *compose, "exec", "-T", "loadgen", "python3", "/bench/harness/validate.py",
            "--server", service, "--transport", "udp", "--names", "/bench/run/queries/probe.txt",
            "--count", "1", *( ["--recursive"] if recursive else [] ),
        ], check=False, env=env)
        if attempt.returncode == 0:
            return
        last_output = attempt.stdout
        time.sleep(0.5)
    logs = run([*compose, "logs", "--no-color", "--tail=100", service], check=False, env=env)
    raise RuntimeError(f"DNS service {service} did not become ready: {last_output}\ncontainer logs:\n{logs.stdout}")


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path, help="new result directory; default is bench/results/runs/<UTC>-<commit>")
    parser.add_argument(
        "--profile-set", choices=("all", "rdns-recursive", "smoke"), default="all",
        help="benchmark all profiles, rDNS recursive profiles, or CI smoke profiles",
    )
    parser.add_argument(
        "--reject-developer-host", action="store_true",
        help="refuse to run on non-Linux developer hosts (PERF-004)",
    )
    parser.add_argument(
        "--compare-manifests", nargs=2, metavar=("BASELINE", "CANDIDATE"), type=Path,
        help="compare two manifest.json files with variance-aware regression thresholds and exit (PERF-005)",
    )
    parser.add_argument("--duration", type=int, default=10, help="seconds per measured sample (default: 10)")
    parser.add_argument("--repetitions", type=int, default=3, help="paired repetitions per profile (default: 3)")
    parser.add_argument("--clients", type=int, default=32, help="dnsperf clients (default: 32)")
    parser.add_argument("--threads", type=int, default=2, help="dnsperf sender threads (default: 2)")
    parser.add_argument(
        "--udp-workers", type=int,
        help="override the resolver's SO_REUSEPORT receive worker count (default: server auto-detection)",
    )
    parser.add_argument(
        "--interleaved-udp-inflight-limits", type=parse_interleaved_inflight_limits,
        help="restart the same resolver binary for a balanced ABBA/BAAB limit matrix; requires rdns-recursive profiles and saturation",
    )
    parser.add_argument("--qps-cap", type=int, default=3000, help="offered-load ceiling per sample (default: 3000)")
    parser.add_argument(
        "--saturation-qps-caps", type=parse_qps_caps,
        help="additional comma-separated offered-load levels for a saturation curve",
    )
    parser.add_argument(
        "--prediction", help="prediction recorded in the manifest; required for saturation measurements",
    )
    parser.add_argument("--miss-count", type=int, default=120000, help="unique QNAMEs per resolver/repetition (default: 120000)")
    return parser


def _validate_cli_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> list[int]:
    host_error = check_benchmark_host(platform.system(), args.reject_developer_host)
    if host_error:
        parser.error(host_error)
    if min(args.duration, args.repetitions, args.clients, args.threads, args.qps_cap, args.miss_count) < 1:
        parser.error("all numeric settings must be positive")
    if args.udp_workers is not None and args.udp_workers < 1:
        parser.error("--udp-workers must be positive")
    try:
        inflight_schedule = interleaved_inflight_schedule(args.interleaved_udp_inflight_limits, args.repetitions)
    except ValueError as error:
        parser.error(str(error))
    if args.interleaved_udp_inflight_limits and (
        args.profile_set != "rdns-recursive" or not args.saturation_qps_caps
    ):
        parser.error("--interleaved-udp-inflight-limits requires --profile-set rdns-recursive and --saturation-qps-caps")
    if args.saturation_qps_caps:
        if not args.prediction or not args.prediction.strip():
            parser.error("--prediction is required with --saturation-qps-caps")
        required_misses = int(max(args.saturation_qps_caps) * args.duration * 1.10)
        if args.miss_count < required_misses:
            parser.error(
                f"--miss-count must be at least {required_misses} so each forwarded-miss saturation sample "
                "gets a unique QNAME corpus with 10% headroom"
            )
    return inflight_schedule


def _run_compare_manifests(paths: list[Path]) -> int:
    base_manifest = json.loads(paths[0].read_text(encoding="utf-8"))
    cand_manifest = json.loads(paths[1].read_text(encoding="utf-8"))
    cmp_errors = compare_manifests(base_manifest, cand_manifest)
    if cmp_errors:
        for err in cmp_errors:
            print(f"FAIL benchmark regression: {err}", file=sys.stderr)
        return 1
    print("PASS PERF-005 candidate manifest within variance-aware baseline thresholds")
    return 0


def _order_profile_specs(profile_specs: list[tuple[str, str, str]], repetition: int) -> list[tuple[str, str, str]]:
    # Alternate the paired resolver order to reduce fixed order bias.
    order = ["resolver", "unbound"] if repetition % 2 == 0 else ["unbound", "resolver"]
    first = [spec for spec in profile_specs if spec[1] not in ("resolver", "unbound") or spec[1] == order[0]]
    second = [spec for spec in profile_specs if spec[1] in ("resolver", "unbound") and spec[1] == order[1]]
    return first + second


def _run_initial_warmups(
    compose: list[str],
    env: dict[str, str],
    run_dir: Path,
    profile_set: str,
    initial_inflight_limit: int,
    records: list[dict[str, object]],
    failures: list[str],
) -> None:
    for target in recursive_targets(profile_set):
        warm_file = "/bench/run/queries/validation.txt"
        warm = run([
            *compose, "exec", "-T", "loadgen", "dnsperf", "-s", target, "-p", "53", "-d", warm_file,
            "-n", "1", "-c", "1", "-m", "udp",
        ], check=False, env=env)
        warm_path = run_dir / "raw" / f"initial-warmup-{target}.txt"
        warm_path.write_text(warm.stdout, encoding="utf-8")
        warm_metrics, warm_errors = inspect_dnsperf(warm.stdout, warm.returncode, require_histogram=False)
        if warm_errors:
            failures.extend(f"initial warmup/{target}: {failure}" for failure in warm_errors)
        warm_resource: dict[str, object] = {}
        if target == "resolver":
            cache_stats, cache_error = resolver_stats(compose, env)
            memory_stats, memory_error = recursive_memory_snapshot(compose, env)
            warm_resource = {**cache_stats, **memory_stats}
            if cache_stats.get("udp_inflight_limit") != initial_inflight_limit:
                failures.append(
                    "initial warmup/resolver: configured UDP in-flight limit does not match control stats"
                )
            for error in (cache_error, memory_error):
                if error:
                    failures.append(f"initial warmup/{target}: {error}")
        records.append({
            "stage": "warmup",
            "profile": "initial-cache-warmup",
            "target": target,
            "transport": "udp",
            "raw_output": str(warm_path.relative_to(run_dir)),
            **warm_metrics,
            **warm_resource,
            **({"validation_errors": warm_errors} if warm_errors else {}),
        })


def _collect_target_post_sample_stats(
    compose: list[str],
    env: dict[str, str],
    target: str,
    resolver_stats_before: dict[str, int],
    include_interleaved_limit: bool,
    include_authority_memory: bool,
) -> tuple[dict[str, object], list[str]]:
    extra: dict[str, object] = {}
    errors: list[str] = []
    if target == "resolver":
        if include_interleaved_limit:
            extra["udp_max_inflight"] = resolver_stats_before.get("udp_inflight_limit")
        cache_stats, cache_stats_error = resolver_stats(compose, env)
        query_counter_delta, query_counter_error = resolver_udp_counter_delta(resolver_stats_before, cache_stats)
        memory_stats, memory_error = recursive_memory_snapshot(compose, env)
        extra.update(cache_stats)
        extra.update(query_counter_delta)
        extra.update(memory_stats)
        for err in (cache_stats_error, query_counter_error, memory_error):
            if err:
                errors.append(err)
    elif target == "authority" and include_authority_memory:
        memory_stats, memory_error = recursive_memory_snapshot(compose, env, service="authority")
        extra.update(memory_stats)
        if memory_error:
            errors.append(memory_error)
    return extra, errors


def _run_dnsperf_sample(
    compose: list[str],
    env: dict[str, str],
    containers: dict[str, str],
    stats_file: Path,
    target: str,
    transport: str,
    relative_query: str,
    raw_path: Path,
    context: dict[str, str],
    args: argparse.Namespace,
    qps_cap: int,
    expected_inflight_limit: int,
    inflight_mismatch_msg: str,
    allow_loss: bool,
) -> tuple[dict[str, object], list[str], dict[str, object], dict[str, object], dict[str, int]]:
    resolver_stats_before: dict[str, int] = {}
    resolver_stats_before_error = None
    if target == "resolver":
        resolver_stats_before, resolver_stats_before_error = resolver_stats(compose, env)
        if resolver_stats_before.get("udp_inflight_limit") != expected_inflight_limit:
            resolver_stats_before_error = inflight_mismatch_msg
    udp_before, udp_before_errors = sample_udp_counters(containers, target)
    udp_sockets_before, udp_sockets_before_errors = sample_udp_socket_counters(containers, target)
    with StatsSampler(containers[target], stats_file, context):
        result = run([
            *compose, "exec", "-T", "loadgen", "dnsperf", "-s", target, "-p", "53",
            "-d", relative_query, "-m", transport, "-l", str(args.duration),
            "-c", str(args.clients), "-T", str(args.threads), "-t", "5", "-q", "10000",
            "-Q", str(qps_cap), "-S", "1", "-O", "latency-histogram",
        ], check=False, env=env)
    udp_after, udp_after_errors = sample_udp_counters(containers, target)
    udp_sockets_after, udp_sockets_after_errors = sample_udp_socket_counters(containers, target)
    raw_path.write_text(result.stdout, encoding="utf-8")
    metrics, sample_failures = inspect_dnsperf(result.stdout, result.returncode, allow_loss=allow_loss)
    udp_sample, udp_errors = complete_udp_counter_sample(udp_before, udp_after)
    udp_sockets_sample, udp_sockets_errors = complete_udp_socket_counter_sample(udp_sockets_before, udp_sockets_after)
    all_errors = [
        *sample_failures, *udp_before_errors, *udp_after_errors, *udp_errors,
        *udp_sockets_before_errors, *udp_sockets_after_errors, *udp_sockets_errors,
    ]
    if resolver_stats_before_error:
        all_errors.append(f"resolver stats before sample: {resolver_stats_before_error}")
    return metrics, all_errors, udp_sample, udp_sockets_sample, resolver_stats_before


def _run_cache_hit_warmup(
    compose: list[str],
    env: dict[str, str],
    target: str,
    relative_query: str,
    warm_path: Path | None,
) -> list[str]:
    warm = run([
        *compose, "exec", "-T", "loadgen", "dnsperf", "-s", target, "-p", "53",
        "-d", relative_query, "-n", "1", "-c", "1", "-m", "udp",
    ], check=False, env=env)
    if warm_path is not None:
        warm_path.write_text(warm.stdout, encoding="utf-8")
    _, warm_errors = inspect_dnsperf(warm.stdout, warm.returncode, require_histogram=False)
    return warm_errors


def _run_fixed_load_phase(
    compose: list[str],
    env: dict[str, str],
    containers: dict[str, str],
    run_dir: Path,
    stats_file: Path,
    validation_file: Path,
    profile_specs: list[tuple[str, str, str]],
    inflight_schedule: list[int],
    args: argparse.Namespace,
    records: list[dict[str, object]],
    failures: list[str],
) -> None:
    for repetition in range(args.repetitions):
        for profile, target, transport in _order_profile_specs(profile_specs, repetition):
            if profile == "recursive-cache-miss-forwarded":
                target_tag = "rdns" if target == "resolver" else "unbound"
                prefix = f"miss-{target_tag}-{repetition}"
                query_file = run_dir / "queries" / f"{prefix}.txt"
                write_query_file(query_file, [f"{prefix}-{index:07d}" for index in range(args.miss_count)])
                relative_query = f"/bench/run/queries/{query_file.name}"
            else:
                query_file = validation_file
                relative_query = "/bench/run/queries/validation.txt"

            warm_errors: list[str] = []
            if profile == "recursive-cache-hit":
                warm_path = run_dir / "raw" / f"warmup-{profile}-{target}-rep{repetition + 1}.txt"
                warm_errors = _run_cache_hit_warmup(compose, env, target, relative_query, warm_path)
                if warm_errors:
                    failures.extend(f"warmup/{profile}/{target}/rep{repetition + 1}: {err}" for err in warm_errors)

            raw_path = run_dir / "raw" / f"{profile}-{target}-{transport}-rep{repetition + 1}.txt"
            context = {"profile": profile, "target": target, "repetition": str(repetition + 1)}
            metrics, sample_errors, udp_sample, udp_sockets_sample, resolver_stats_before = _run_dnsperf_sample(
                compose, env, containers, stats_file, target, transport, relative_query, raw_path, context,
                args, args.qps_cap, inflight_schedule[0],
                "reported UDP in-flight limit differs from the configured initial limit", allow_loss=False,
            )
            extra, post_errors = _collect_target_post_sample_stats(
                compose, env, target, resolver_stats_before,
                include_interleaved_limit=bool(args.interleaved_udp_inflight_limits),
                include_authority_memory=True,
            )
            sample_failures = [*warm_errors, *sample_errors, *post_errors]
            sample: dict[str, object] = {
                **context,
                "transport": transport,
                "workload_sha256": sha256(query_file),
                "raw_output": str(raw_path.relative_to(run_dir)),
                "udp_counters": udp_sample,
                "udp_socket_counters": udp_sockets_sample,
                **metrics,
                **extra,
            }
            if sample_failures:
                sample["validation_errors"] = sample_failures
                failures.extend(f"{profile}/{target}/rep{repetition + 1}: {err}" for err in sample_failures)
            records.append(sample)
            print(
                f"{profile:34} {target:9} rep={repetition + 1} qps={metrics['qps']:.1f} "
                f"latency_avg_ms={metrics['average_latency_seconds'] * 1000:.3f} "
                f"lost={metrics['queries_lost']}",
                flush=True,
            )


def _restart_resolver_for_inflight_limit(
    compose: list[str],
    env: dict[str, str],
    run_dir: Path,
    recursive_config: Path,
    write_resolver_config,
    active_inflight_limit: int,
    repetition: int,
) -> Path:
    write_resolver_config(active_inflight_limit)
    snapshot = run_dir / "config" / f"recursive-limit-{active_inflight_limit}-rep{repetition + 1}.toml"
    snapshot.write_text(recursive_config.read_text(encoding="utf-8"), encoding="utf-8")
    run([*compose, "restart", "resolver"], env=env)
    wait_for_dns_service(compose, env, "resolver", recursive=True)
    active_stats, active_error = resolver_stats(compose, env)
    if active_error:
        raise RuntimeError(f"failed to verify resolver limits for repetition {repetition + 1}: {active_error}")
    if active_stats["udp_inflight_limit"] != active_inflight_limit:
        raise RuntimeError(
            f"resolver reports UDP in-flight limit {active_stats['udp_inflight_limit']}, "
            f"expected {active_inflight_limit}"
        )
    return snapshot


def _rotate_saturation_caps(caps: list[int], repetition: int) -> list[int]:
    rotated = caps
    if repetition % len(caps) != 0:
        shift = repetition % len(caps)
        rotated = caps[shift:] + caps[:shift]
    return list(reversed(rotated)) if repetition % 2 else rotated


def _run_saturation_phase(
    compose: list[str],
    env: dict[str, str],
    containers: dict[str, str],
    run_dir: Path,
    stats_file: Path,
    validation_file: Path,
    recursive_config: Path,
    write_resolver_config,
    profile_specs: list[tuple[str, str, str]],
    inflight_schedule: list[int],
    args: argparse.Namespace,
    records: list[dict[str, object]],
    failures: list[str],
) -> None:
    for repetition in range(args.repetitions):
        active_inflight_limit = inflight_schedule[repetition]
        resolver_config_snapshot = (
            _restart_resolver_for_inflight_limit(
                compose, env, run_dir, recursive_config, write_resolver_config, active_inflight_limit, repetition,
            )
            if args.interleaved_udp_inflight_limits
            else None
        )
        caps = _rotate_saturation_caps(args.saturation_qps_caps, repetition)
        ordered_specs = _order_profile_specs(profile_specs, repetition)
        for load_index, qps_cap in enumerate(caps):
            for profile, target, transport in ordered_specs:
                if profile == "recursive-cache-miss-forwarded":
                    cohort = repetition // 2 + 1 if args.interleaved_udp_inflight_limits else repetition + 1
                    suffix = f"pair{cohort}" if args.interleaved_udp_inflight_limits else f"r{cohort}"
                    prefix = f"satmiss-q{qps_cap}-{suffix}"
                    query_file = run_dir / "queries" / f"{prefix}.txt"
                    write_query_file(query_file, [f"{prefix}-{index:07d}" for index in range(args.miss_count)])
                    relative_query = f"/bench/run/queries/{query_file.name}"
                else:
                    query_file = validation_file
                    relative_query = "/bench/run/queries/validation.txt"

                warm_errors: list[str] = []
                if profile == "recursive-cache-hit":
                    warm_errors = _run_cache_hit_warmup(compose, env, target, relative_query, None)
                    if warm_errors:
                        failures.extend(
                            f"saturation warmup/{profile}/{target}/cap{qps_cap}/rep{repetition + 1}: {err}"
                            for err in warm_errors
                        )

                raw_path = run_dir / "raw" / f"saturation-{profile}-{target}-{transport}-qps{qps_cap}-rep{repetition + 1}.txt"
                context = {
                    "profile": f"saturation-{profile}-qps{qps_cap}",
                    "target": target,
                    "repetition": str(repetition + 1),
                    "udp_max_inflight": str(active_inflight_limit),
                }
                metrics, sample_errors, udp_sample, udp_sockets_sample, resolver_stats_before = _run_dnsperf_sample(
                    compose, env, containers, stats_file, target, transport, relative_query, raw_path, context,
                    args, qps_cap, active_inflight_limit,
                    "reported UDP in-flight limit differs from the interleaved schedule", allow_loss=True,
                )
                extra, post_errors = _collect_target_post_sample_stats(
                    compose, env, target, resolver_stats_before,
                    include_interleaved_limit=bool(args.interleaved_udp_inflight_limits),
                    include_authority_memory=False,
                )
                sample_failures = [*warm_errors, *sample_errors, *post_errors]
                sample: dict[str, object] = {
                    "stage": "saturation",
                    "profile": profile,
                    "target": target,
                    "repetition": str(repetition + 1),
                    "transport": transport,
                    "offered_qps_cap": qps_cap,
                    **({"udp_max_inflight": active_inflight_limit} if args.interleaved_udp_inflight_limits else {}),
                    **({"resolver_config": str(resolver_config_snapshot.relative_to(run_dir))} if resolver_config_snapshot else {}),
                    "load_order_index": load_index,
                    "load_outcome": (
                        "lossless"
                        if metrics["queries_lost"] == 0
                        and metrics["response_codes"] == {"NOERROR": metrics["queries_completed"]}
                        else "overloaded_or_error"
                    ),
                    "loss_rate": metrics["queries_lost"] / metrics["queries_sent"] if metrics["queries_sent"] else None,
                    "non_noerror_responses": sum(
                        count for code, count in metrics["response_codes"].items() if code != "NOERROR"
                    ),
                    "workload_sha256": sha256(query_file),
                    "raw_output": str(raw_path.relative_to(run_dir)),
                    "udp_counters": udp_sample,
                    "udp_socket_counters": udp_sockets_sample,
                    **metrics,
                    **extra,
                }
                if sample_failures:
                    sample["validation_errors"] = sample_failures
                    failures.extend(
                        f"saturation/{profile}/{target}/cap{qps_cap}/rep{repetition + 1}: {err}"
                        for err in sample_failures
                    )
                records.append(sample)
                print(
                    f"saturation {profile:29} {target:8} cap={qps_cap:7} "
                    f"completed_qps={metrics['completed_qps']:.1f} "
                    f"loss={sample['loss_rate']} codes={metrics['response_codes']}",
                    flush=True,
                )


def _build_benchmark_manifest(
    run_dir: Path,
    source_hash: str,
    dirty: bool,
    server_image: str,
    tools_image: str,
    image_ids: dict[str, str],
    containers: dict[str, str],
    env: dict[str, str],
    project: str,
    benchmark_env: dict[str, object],
    args: argparse.Namespace,
    records: list[dict[str, object]],
    failures: list[str],
    summary: dict[str, object],
) -> dict[str, object]:
    cpu_model = (
        run(["sysctl", "-n", "machdep.cpu.brand_string"], check=False).stdout.strip()
        if platform.system() == "Darwin"
        else platform.processor()
    )
    memory_bytes = (
        run(["sysctl", "-n", "hw.memsize"], check=False).stdout.strip()
        if platform.system() == "Darwin"
        else "unknown"
    )
    binary_path = run_dir / "rdns-tested"
    run(["docker", "cp", f"{containers['resolver']}:/usr/local/bin/rdns", str(binary_path)])
    builder_image, compile_command = dockerfile_builder_spec(REPO / "Dockerfile")
    builder_image_id = resolve_builder_image_id(builder_image)
    container_kernel = tool_output(env, project, "uname", "-r").strip()
    return {
        "schema_version": 2,
        "status": "failed" if failures else "passed",
        "failures": failures,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "source": {"git_commit": source_hash, "git_dirty": dirty, "cargo_lock_sha256": sha256(REPO / "Cargo.lock")},
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "container_kernel": container_kernel,
            "machine": platform.machine(),
            "cpu_model": cpu_model,
            "logical_cpus": os.cpu_count(),
            "memory_bytes": memory_bytes,
            "rustc": run(["rustc", "--version"]).stdout.strip(),
            "cargo": run(["cargo", "--version"]).stdout.strip(),
            "docker_server": run(["docker", "info", "--format", "{{.ServerVersion}} {{.OSType}}/{{.Architecture}}"]).stdout.strip(),
        },
        "container_images": {
            "rdns": {"reference": server_image, "image_id": image_ids["rdns"]},
            "tools": {"reference": tools_image, "image_id": image_ids["tools"]},
            "rust_builder": {
                "reference": builder_image,
                "image_id": builder_image_id,
                "compile_command": compile_command,
                "cargo_features": extract_cargo_features(compile_command),
                "rustflags": "unset",
            },
        },
        "tested_binary": {"path": str(binary_path.relative_to(run_dir)), "sha256": sha256(binary_path)},
        "tools": {
            "dnsperf_package": tool_output(env, project, "dpkg-query", "-W", "-f=${Version}", "dnsperf").strip(),
            "unbound": tool_output(env, project, "unbound", "-V").splitlines()[0],
        },
        "settings": benchmark_env,
        "performance_gate": evaluate_saturation_gate(records),
        "validation": {
            "fixture": "192.0.2.80 wildcard A in bench.example.com served by local rDNS authoritative instance",
            "transports": ["udp", "tcp"],
            "targets": [
                "rDNS authoritative",
                *("rDNS forwarder" for target in recursive_targets(args.profile_set) if target == "resolver"),
                *("Unbound forwarder" for target in recursive_targets(args.profile_set) if target == "unbound"),
            ],
            "sampled_before_measurement": True,
            "udp_namespace_counters_captured_before_and_after_each_measured_sample": True,
            "udp_per_socket_drop_snapshots_captured_before_and_after_each_measured_sample": True,
            "udp_per_socket_drop_counter_identity": "Linux /proc/net/udp and /proc/net/udp6 inode; deltas only for sockets present in both snapshots",
            "udp_drop_counters_include_target_and_loadgen": True,
            "dnsperf_requires_zero_loss_and_all_NOERROR_for_fixed_load": True,
            "fixed_load_requires_zero_loss_and_all_NOERROR": True,
            "saturation_records_loss_and_response_codes_as_measured_outcomes": True,
        },
        "samples": records,
        "summary": summary,
        "artifacts": {
            str(path.relative_to(run_dir)): {"sha256": sha256(path), "size_bytes": path.stat().st_size}
            for path in sorted(run_dir.rglob("*")) if path.is_file() and path.name != "manifest.json"
        },
        "harness_sha256": {
            path.name: sha256(path)
            for path in sorted(HARNESS.rglob("*"))
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
        },
        "source_artifact_sha256": {
            str(path.relative_to(REPO)): sha256(path)
            for path in (REPO / "Dockerfile", REPO / "Cargo.toml", HARNESS / "Dockerfile.tools", COMPOSE)
            if path.is_file()
        },
    }


def _validate_dns_services(
    compose: list[str],
    env: dict[str, str],
    run_dir: Path,
    profile_set: str,
    hit_count: int,
) -> None:
    validation_services = [("authority", False), *((target, True) for target in recursive_targets(profile_set))]
    for service, recursive in validation_services:
        wait_for_dns_service(compose, env, service, recursive)
    for service, recursive in validation_services:
        for transport in ("udp", "tcp"):
            attempt = run([
                *compose, "exec", "-T", "loadgen", "python3", "/bench/harness/validate.py",
                "--server", service, "--transport", transport, "--names", "/bench/run/queries/validation.txt",
                "--count", str(hit_count), *(["--recursive"] if recursive else []),
            ], check=False, env=env)
            if attempt.returncode:
                raise RuntimeError(f"response validation failed for {service}/{transport}\n{attempt.stdout}")
            (run_dir / "raw" / f"validation-{service}-{transport}.txt").write_text(attempt.stdout, encoding="utf-8")


def main() -> int:
    parser = _build_arg_parser()
    args = parser.parse_args()
    if args.compare_manifests:
        return _run_compare_manifests(args.compare_manifests)
    inflight_schedule = _validate_cli_args(parser, args)

    source_hash = run(["git", "rev-parse", "HEAD"]).stdout.strip()
    dirty = bool(run(["git", "status", "--porcelain"]).stdout.strip())
    if dirty:
        parser.error("source checkout must be clean; commit harness and source changes first")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = (args.run_dir or (REPO / "bench" / "results" / "runs" / f"{timestamp}-{source_hash[:12]}")).resolve()
    if run_dir.exists():
        parser.error(f"run directory already exists: {run_dir}")
    run_dir.mkdir(parents=True)
    for folder in ("queries", "raw", "resources"):
        (run_dir / folder).mkdir()

    project = f"rdnsbench{os.getpid():x}{secrets.token_hex(3)}".lower()
    server_image = f"{SERVER_IMAGE}:{source_hash[:12]}"
    tools_image = f"{TOOLS_IMAGE}:2.14.0-5_unbound-1.26.2"
    env = os.environ.copy()
    env.update({
        "RDNS_BENCH_SERVER_IMAGE": server_image,
        "RDNS_BENCH_TOOLS_IMAGE": tools_image,
        "RDNS_BENCH_RUN_DIR": str(run_dir),
    })
    if args.udp_workers is not None:
        env["RDNS_BENCH_UDP_WORKERS"] = str(args.udp_workers)
    network_name = f"{project}-net"
    compose = ["docker", "compose", "-p", project, "-f", str(COMPOSE)]
    stats_file = run_dir / "resources" / "docker-stats.tsv"
    records: list[dict[str, object]] = []
    failures: list[str] = []
    containers: dict[str, str] = {}
    network_created = False
    try:
        network_subnet, network_addresses = allocate_internal_network(network_name)
        network_created = True
        recursive_config = run_dir / "config" / "recursive.toml"
        unbound_config = run_dir / "config" / "unbound.conf"
        resolver_config_values = {
            "@@AUTHORITY_IP@@": network_addresses["RDNS_BENCH_AUTHORITY_IP"],
            "@@NETWORK_CIDR@@": network_addresses["RDNS_BENCH_NETWORK_CIDR"],
        }

        def write_resolver_config(limit: int) -> None:
            render_network_config(
                HARNESS / "config" / "recursive.toml",
                recursive_config,
                {**resolver_config_values, "@@UDP_MAX_INFLIGHT@@": str(limit)},
            )

        write_resolver_config(inflight_schedule[0])
        render_network_config(
            HARNESS / "config" / "unbound.conf",
            unbound_config,
            {"@@AUTHORITY_IP@@": network_addresses["RDNS_BENCH_AUTHORITY_IP"]},
        )
        env.update(network_addresses)
        env.update({
            "RDNS_BENCH_NETWORK": network_name,
            "RDNS_BENCH_RECURSIVE_CONFIG": str(recursive_config),
            "RDNS_BENCH_UNBOUND_CONFIG": str(unbound_config),
            "RDNS_BENCH_RUNTIME_CONFIG_DIR": str(recursive_config.parent),
        })
        print(f"building server image {server_image}", flush=True)
        run([*compose, "build", "--build-arg", "BUILDKIT_INLINE_CACHE=1", "authority"], env=env)
        run(["docker", "build", "--file", str(HARNESS / "Dockerfile.tools"), "--tag", tools_image, str(HARNESS)], env=env)
        image_ids = {"rdns": docker_image_id(server_image), "tools": docker_image_id(tools_image)}
        services = compose_services(args.profile_set)
        run([*compose, "up", "-d", *services], env=env)
        for service in services:
            containers[service] = run([*compose, "ps", "-q", service], env=env).stdout.strip()
            if not containers[service]:
                raise RuntimeError(f"compose did not start service {service}")
        if "unbound" in services:
            run([*compose, "exec", "-T", "loadgen", "unbound-checkconf", "/bench/config/unbound.conf"], env=env)

        validation_file = run_dir / "queries" / "validation.txt"
        hit_labels = [f"hit-{index:05d}" for index in range(512)]
        write_query_file(validation_file, hit_labels)
        write_query_file(run_dir / "queries" / "probe.txt", ["probe"])
        _validate_dns_services(compose, env, run_dir, args.profile_set, len(hit_labels))

        benchmark_env: dict[str, object] = {
            "profile_set": args.profile_set,
            "udp_inflight_limits_matrix": args.interleaved_udp_inflight_limits or [],
            "udp_inflight_limit_schedule": inflight_schedule,
            "duration_seconds": args.duration,
            "repetitions": args.repetitions,
            "clients": args.clients,
            "threads": args.threads,
            "udp_workers_override": args.udp_workers,
            "qps_cap": args.qps_cap,
            "saturation_qps_caps": args.saturation_qps_caps or [],
            "prediction": args.prediction,
            "dnsperf_timeout_seconds": 5,
            "dnsperf_queue_depth_per_client": 10000,
            "maximum_unique_miss_qnames_per_sample": args.miss_count,
            "server_cpu_limit": "2 CPUs",
            "server_memory_limit": "1 GiB",
            "loadgen_cpu_limit": "2 CPUs",
            "warmup": "512 deterministic A queries before each cache-hit sample",
            "network": "Docker internal network; no external DNS route",
            "network_subnet": network_subnet,
        }
        _run_initial_warmups(compose, env, run_dir, args.profile_set, inflight_schedule[0], records, failures)
        profile_specs = select_profile_specs(args.profile_set)
        _run_fixed_load_phase(
            compose, env, containers, run_dir, stats_file, validation_file,
            profile_specs, inflight_schedule, args, records, failures,
        )
        if args.saturation_qps_caps:
            _run_saturation_phase(
                compose, env, containers, run_dir, stats_file, validation_file,
                recursive_config, write_resolver_config, profile_specs, inflight_schedule, args, records, failures,
            )

        summary = summarize([record for record in records if record.get("stage") != "warmup"])
        (run_dir / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        manifest = _build_benchmark_manifest(
            run_dir, source_hash, dirty, server_image, tools_image, image_ids,
            containers, env, project, benchmark_env, args, records, failures, summary,
        )
        manifest_path = run_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"benchmark manifest: {manifest_path}", flush=True)
        if failures:
            print("benchmark rejected: " + "; ".join(failures), file=sys.stderr, flush=True)
            return 1
        return 0
    except Exception as exc:
        manifest_path = run_dir / "manifest.json"
        if not manifest_path.exists():
            failure_manifest = {
                "schema_version": 2,
                "status": "failed",
                "failures": [*failures, f"unhandled exception: {exc}"],
                "captured_at_utc": datetime.now(timezone.utc).isoformat(),
                "source": {"git_commit": source_hash, "git_dirty": dirty, "cargo_lock_sha256": sha256(REPO / "Cargo.lock")},
                "samples": records,
                "summary": summarize([record for record in records if record.get("stage") != "warmup"]),
            }
            manifest_path.write_text(json.dumps(failure_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        raise
    finally:
        if network_created:
            result = run([*compose, "down", "--volumes", "--remove-orphans"], check=False, env=env)
            if result.returncode:
                print(f"compose cleanup failed:\n{result.stdout}", file=sys.stderr)
            network_result = run(["docker", "network", "rm", network_name], check=False)
            if network_result.returncode:
                print(f"benchmark network cleanup failed:\n{network_result.stdout}", file=sys.stderr)


def summarize(records: list[dict[str, object]]) -> dict[str, object]:
    groups: dict[tuple[str, str, str, str, int | None, int | None], list[dict[str, object]]] = {}
    for record in records:
        stage = str(record.get("stage", "fixed-load"))
        offered_cap = int(record["offered_qps_cap"]) if "offered_qps_cap" in record else None
        inflight_limit = int(record["udp_max_inflight"]) if "udp_max_inflight" in record else None
        key = (str(record["profile"]), str(record["target"]), str(record["transport"]), stage, offered_cap, inflight_limit)
        groups.setdefault(key, []).append(record)
    result = {}
    for (profile, target, transport, stage, offered_cap, inflight_limit), samples in sorted(groups.items()):
        qps = [float(sample["qps"]) for sample in samples]
        completed_qps = [float(sample["completed_qps"]) for sample in samples]
        average = [float(sample["average_latency_seconds"]) for sample in samples]
        percentiles = [sample["latency_percentiles_seconds"] for sample in samples]
        key = f"{profile}/{target}/{transport}"
        if stage != "fixed-load":
            key = f"{stage}/{key}/offered-qps={offered_cap}"
        if inflight_limit is not None:
            key = f"{key}/udp-inflight={inflight_limit}"
        p99_values = [
            float(p["p99"]) for p in percentiles if isinstance(p, dict) and p.get("p99") is not None
        ]
        result[key] = {
            "stage": stage,
            "offered_qps_cap": offered_cap,
            "udp_max_inflight": inflight_limit,
            "repetitions": len(samples),
            "qps_samples": qps,
            "qps_median": statistics.median(qps),
            "qps_stdev": statistics.stdev(qps) if len(qps) > 1 else 0.0,
            "completed_qps_samples": completed_qps,
            "completed_qps_median": statistics.median(completed_qps),
            "qps_min": min(qps),
            "qps_max": max(qps),
            "average_latency_seconds_samples": average,
            "latency_histogram_percentiles_samples": percentiles,
            "latency_p99_median_seconds": statistics.median(p99_values) if p99_values else None,
            "latency_p99_max_seconds": max(p99_values) if p99_values else None,
            "all_queries_successful": all(sample["queries_lost"] == 0 and sample["queries_completed"] == sample["queries_sent"] for sample in samples),
            "all_samples_measurement_valid": all(not sample.get("validation_errors") for sample in samples),
            "lossless_sample_count": sum(sample["queries_lost"] == 0 for sample in samples),
            "sample_outcomes": [sample.get("load_outcome", "lossless") for sample in samples],
        }
    return result


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"benchmark failed: {error}", file=sys.stderr)
        raise SystemExit(1)
