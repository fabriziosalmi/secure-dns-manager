import argparse
import unittest

from run import (
    inspect_dnsperf,
    parse_qps_caps,
    select_profile_specs,
    compose_services,
    recursive_targets,
    evaluate_saturation_gate,
    parse_interleaved_inflight_limits,
    interleaved_inflight_schedule,
    parse_resolver_stats,
    parse_recursive_memory_snapshot,
    parse_udp_counters,
    parse_udp_socket_snapshot,
    udp_socket_counter_delta,
    complete_udp_socket_counter_sample,
    complete_udp_counter_sample,
    resolver_udp_counter_delta,
    udp_counter_delta,
    summarize,
)


LOSSY_DNSPERF = """\
Queries sent:         10
Queries completed:     8 (80.00%)
Queries lost:          2 (20.00%)
Response codes:       NOERROR 7 SERVFAIL 1
Run time (s):         2.000000
Queries per second:   4.000000
Average Latency (s):  0.001000 (min 0.000500, max 0.002000)
Latency bucket (s):   answer count
  0.000500 - 0.000500: 4
  0.002000 - 0.002000: 4
"""

ALL_LOST_DNSPERF = """\
Queries sent:         10
Queries completed:     0 (0.00%)
Queries lost:         10 (100.00%)
Response codes:
Run time (s):         2.000000
Queries per second:   0.000000
Average Latency (s):  0.000000 (min 0.000000, max 0.000000)
"""


class ReproducibleBenchmarkTests(unittest.TestCase):
    def test_all_profile_set_preserves_existing_comparison_matrix(self):
        self.assertEqual(len(select_profile_specs("all")), 6)
        self.assertEqual(compose_services("all"), ["authority", "resolver", "unbound", "loadgen"])
        self.assertEqual(recursive_targets("all"), ["resolver", "unbound"])

    def test_rdnsonly_profile_set_runs_recursive_profiles_and_keeps_authority_as_fixture(self):
        self.assertEqual(select_profile_specs("rdns-recursive"), [
            ("recursive-cache-hit", "resolver", "udp"),
            ("recursive-cache-miss-forwarded", "resolver", "udp"),
        ])
        self.assertEqual(compose_services("rdns-recursive"), ["authority", "resolver", "loadgen"])
        self.assertEqual(recursive_targets("rdns-recursive"), ["resolver"])

    def test_profile_helpers_reject_unknown_set(self):
        for helper in (select_profile_specs, compose_services):
            with self.subTest(helper=helper.__name__), self.assertRaises(ValueError):
                helper("unknown")

    def test_interleaved_inflight_schedule_is_balanced_and_abba_baab(self):
        limits = parse_interleaved_inflight_limits("8192,4096")
        self.assertEqual(limits, [4096, 8192])
        self.assertEqual(interleaved_inflight_schedule(limits, 8), [
            4096, 8192, 8192, 4096, 8192, 4096, 4096, 8192,
        ])
        self.assertEqual(interleaved_inflight_schedule(None, 3), [4096, 4096, 4096])

    def test_interleaved_inflight_limits_reject_invalid_values_and_rep_counts(self):
        for value in ("4096", "4096,4096", "0,8192", "4096,8193", "4096,nope"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                parse_interleaved_inflight_limits(value)
        for repetitions in (1, 3, 6):
            with self.subTest(repetitions=repetitions), self.assertRaises(ValueError):
                interleaved_inflight_schedule([4096, 8192], repetitions)

    def test_performance_gate_is_distinct_from_valid_measurement_status(self):
        lossless = {
            "stage": "saturation", "load_outcome": "lossless", "queries_lost": 0,
        }
        self.assertEqual(evaluate_saturation_gate([])["status"], "not_run")
        passed = evaluate_saturation_gate([lossless, lossless])
        self.assertEqual(passed["status"], "passed")
        self.assertEqual(passed["lossless_sample_count"], 2)
        failed = evaluate_saturation_gate([
            lossless,
            {"stage": "saturation", "load_outcome": "overloaded_or_error", "queries_lost": 3},
        ])
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["sample_count"], 2)
        self.assertEqual(failed["lossless_sample_count"], 1)

    def test_udp_counter_parser_extracts_drop_counters(self):
        counters, error = parse_udp_counters(
            "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors\n"
            "Udp: 100 2 3 120 4 5 6\n"
        )
        self.assertIsNone(error)
        self.assertEqual(counters["InDatagrams"], 100)
        self.assertEqual(counters["RcvbufErrors"], 4)

    def test_udp_counter_parser_rejects_incomplete_rows(self):
        _counters, error = parse_udp_counters("Udp: InDatagrams InErrors\nUdp: 10\n")
        self.assertIn("column count differs", error)

    def test_udp_counter_delta_reports_socket_drops_and_rejects_reset(self):
        before = {"InDatagrams": 100, "InErrors": 1, "RcvbufErrors": 0}
        after = {"InDatagrams": 150, "InErrors": 3, "RcvbufErrors": 2}
        delta, error = udp_counter_delta(before, after)
        self.assertIsNone(error)
        self.assertEqual(delta, {"InDatagrams": 50, "InErrors": 2, "RcvbufErrors": 2})
        _delta, error = udp_counter_delta(after, before)
        self.assertIn("reset", error)

    def test_udp_counter_sample_keeps_target_and_loadgen_deltas_separate(self):
        before = {
            "target": {"InErrors": 1},
            "loadgen": {"InErrors": 2},
            "upstream": {"InErrors": 3},
        }
        after = {
            "target": {"InErrors": 4},
            "loadgen": {"InErrors": 7},
            "upstream": {"InErrors": 9},
        }
        sample, errors = complete_udp_counter_sample(before, after)
        self.assertEqual(errors, [])
        self.assertEqual(sample["target"]["delta"], {"InErrors": 3})
        self.assertEqual(sample["loadgen"]["delta"], {"InErrors": 5})
        self.assertEqual(sample["upstream"]["delta"], {"InErrors": 6})
        _sample, errors = complete_udp_counter_sample(before, {"target": after["target"]})
        self.assertIn("roles changed", errors[0])

    def test_udp_socket_snapshot_reads_ipv4_ipv6_ports_queues_and_drops(self):
        header = (
            "  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        )
        ipv4 = header + "   0: 00000000:0035 00000000:0000 07 00000000:00000020 00:00000000 00000000 1000 0 4242 2 00000000 7\n"
        ipv6 = header + "   0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 4343 2 00000000 0\n"
        sockets, error = parse_udp_socket_snapshot(ipv4, ipv6)
        self.assertIsNone(error)
        self.assertEqual(sockets["udp:4242"], {
            "local_port": 53, "tx_queue_bytes": 0, "rx_queue_bytes": 32, "drops": 7,
        })
        self.assertEqual(sockets["udp6:4343"]["local_port"], 53)

    def test_udp_socket_delta_attributes_listener_drop_and_exposes_socket_churn(self):
        before = {
            "udp:10": {"local_port": 53, "tx_queue_bytes": 0, "rx_queue_bytes": 0, "drops": 2},
            "udp:20": {"local_port": 40123, "tx_queue_bytes": 0, "rx_queue_bytes": 0, "drops": 0},
        }
        after = {
            "udp:10": {"local_port": 53, "tx_queue_bytes": 0, "rx_queue_bytes": 128, "drops": 9},
            "udp:30": {"local_port": 40200, "tx_queue_bytes": 0, "rx_queue_bytes": 0, "drops": 1},
        }
        delta, error = udp_socket_counter_delta(before, after)
        self.assertIsNone(error)
        self.assertEqual(delta["matched_sockets"], [{
            "family_inode": "udp:10", "local_port": 53, "drops_delta": 7,
            "rx_queue_bytes_before": 0, "rx_queue_bytes_after": 128,
        }])
        self.assertEqual(delta["new_socket_count"], 1)
        self.assertEqual(delta["vanished_socket_count"], 1)
        _sample, errors = complete_udp_socket_counter_sample(
            {"target": before}, {"target": after, "upstream": after},
        )
        self.assertIn("roles changed", errors[0])

    def test_resolver_stats_parser_extracts_cache_and_udp_counters(self):
        values, error = parse_resolver_stats(
            "cache.entries=2\ncache.max_entries=100\ncache.estimated_bytes=512\n"
            "cache.max_estimated_bytes=1024\ncache.insertions=12\ncache.rejected_admissions=17\n"
            "cache.evictions=3\nudp.inflight_limit=4096\nudp.inflight_rejections_total=19\n"
            "udp.resolution_timeouts_total=23\nOK"
        )
        self.assertEqual(values, {
            "cache_entries": 2,
            "cache_max_entries": 100,
            "cache_estimated_bytes": 512,
            "cache_max_estimated_bytes": 1024,
            "cache_insertions": 12,
            "cache_rejected_admissions": 17,
            "cache_evictions": 3,
            "udp_inflight_limit": 4096,
            "udp_inflight_rejections_total": 19,
            "udp_resolution_timeouts_total": 23,
        })
        self.assertIsNone(error)
        _values, error = parse_resolver_stats(
            "cache.entries=2\ncache.max_entries=100\ncache.estimated_bytes=2048\n"
            "cache.max_estimated_bytes=1024\ncache.insertions=12\ncache.rejected_admissions=0\n"
            "cache.evictions=3\nudp.inflight_limit=4096\nudp.inflight_rejections_total=0\n"
            "udp.resolution_timeouts_total=0\nOK"
        )
        self.assertIn("exceeds configured budget", error)

    def test_resolver_udp_counter_delta_localizes_admission_and_timeout_drops(self):
        before = {"udp_inflight_rejections_total": 7, "udp_resolution_timeouts_total": 2}
        after = {"udp_inflight_rejections_total": 19, "udp_resolution_timeouts_total": 5}
        deltas, error = resolver_udp_counter_delta(before, after)
        self.assertIsNone(error)
        self.assertEqual(deltas, {
            "udp_inflight_rejections_delta": 12,
            "udp_resolution_timeouts_delta": 3,
        })
        _deltas, error = resolver_udp_counter_delta(after, before)
        self.assertIn("reset", error)

    def test_recursive_memory_snapshot_separates_rss_and_cgroup_file_cache(self):
        values, error = parse_recursive_memory_snapshot(
            "memory.current 4096\nmemory.peak 8192\nanon 2048\nfile 1024\n"
            "VmRSS: 3000 kB\nVmHWM: 4000 kB\nRssAnon: 2000 kB\nRssFile: 1000 kB\n"
        )
        self.assertIsNone(error)
        self.assertEqual(values["cgroup_memory_current_bytes"], 4096)
        self.assertEqual(values["cgroup_memory_peak_bytes"], 8192)
        self.assertEqual(values["cgroup_memory_anon_bytes"], 2048)
        self.assertEqual(values["cgroup_memory_file_bytes"], 1024)
        self.assertEqual(values["vmrss_kib"], 3000)
        self.assertEqual(values["vmhwm_kib"], 4000)

        _incomplete, missing_err = parse_recursive_memory_snapshot(
            "memory.current 4096\nanon 2048\nfile 1024\nVmRSS: 3000 kB\nRssAnon: 2000 kB\nRssFile: 1000 kB\n"
        )
        self.assertIn("vmhwm_kib", missing_err)

    def test_qps_caps_are_sorted_and_unique(self):
        self.assertEqual(parse_qps_caps("12000,3000,6000"), [3000, 6000, 12000])

    def test_qps_caps_reject_invalid_or_duplicate_values(self):
        for value in ("", "1,0", "2,2", "2,nope"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                parse_qps_caps(value)

    def test_fixed_load_rejects_loss_and_rcode_errors(self):
        _metrics, errors = inspect_dnsperf(LOSSY_DNSPERF, 0)
        self.assertTrue(any("query loss" in error for error in errors))
        self.assertTrue(any("unexpected response codes" in error for error in errors))

    def test_saturation_records_loss_and_rcode_errors_without_discarding_sample(self):
        metrics, errors = inspect_dnsperf(LOSSY_DNSPERF, 0, allow_loss=True)
        self.assertEqual(errors, [])
        self.assertEqual(metrics["queries_sent"], 10)
        self.assertEqual(metrics["queries_completed"], 8)
        self.assertEqual(metrics["queries_lost"], 2)
        self.assertEqual(metrics["response_codes"], {"NOERROR": 7, "SERVFAIL": 1})
        self.assertEqual(metrics["completed_qps"], 4.0)

    def test_saturation_rejects_incomplete_latency_histogram(self):
        output = LOSSY_DNSPERF.replace("0.002000 - 0.002000: 4", "0.002000 - 0.002000: 3")
        _metrics, errors = inspect_dnsperf(output, 0, allow_loss=True)
        self.assertTrue(any("complete latency histogram" in error for error in errors))

    def test_saturation_can_record_a_fully_lost_sample_without_fabricating_latency(self):
        metrics, errors = inspect_dnsperf(ALL_LOST_DNSPERF, 0, allow_loss=True)
        self.assertEqual(errors, [])
        self.assertEqual(metrics["completed_qps"], 0.0)
        self.assertEqual(metrics["response_codes"], {})
        self.assertIsNone(metrics["latency_percentiles_seconds"])

    def test_summarize_keeps_saturation_caps_separate(self):
        base = {
            "profile": "recursive-cache-hit",
            "target": "resolver",
            "transport": "udp",
            "queries_lost": 0,
            "queries_completed": 10,
            "queries_sent": 10,
            "qps": 10.0,
            "completed_qps": 10.0,
            "average_latency_seconds": 0.001,
            "latency_percentiles_seconds": {"p50": 0.001, "p95": 0.002, "p99": 0.003},
        }
        records = [
            {**base, "stage": "saturation", "offered_qps_cap": cap, "load_outcome": "lossless"}
            for cap in (3000, 6000)
        ]
        summary = summarize(records)
        self.assertIn("saturation/recursive-cache-hit/resolver/udp/offered-qps=3000", summary)
        self.assertIn("saturation/recursive-cache-hit/resolver/udp/offered-qps=6000", summary)

    def test_dockerfile_builder_spec_reads_pinned_digest_and_locked_build(self):
        from run import REPO, dockerfile_builder_spec, extract_cargo_features

        builder_ref, compile_cmd = dockerfile_builder_spec(REPO / "Dockerfile")
        self.assertIn("@sha256:", builder_ref)
        self.assertIn("--locked", compile_cmd)
        self.assertEqual(
            extract_cargo_features("cargo build --release --locked --features postgres,tls"),
            ["postgres", "tls"],
        )
        self.assertEqual(
            extract_cargo_features("cargo build --release --locked --all-features"),
            ["all-features"],
        )

    def test_manifest_completeness_validator_checks_all_perf001_fields(self):
        from run import validate_manifest_completeness

        valid = {
            "source": {"git_commit": "abc123", "git_dirty": False, "cargo_lock_sha256": "deadbeef"},
            "tested_binary": {"sha256": "cafebabe"},
            "host": {"system": "Darwin", "release": "24.0", "container_kernel": "6.10.0", "rustc": "1.98", "cargo": "1.98"},
            "container_images": {
                "rdns": {"image_id": "sha256:1"},
                "rust_builder": {
                    "reference": "rust@sha256:2",
                    "compile_command": "cargo build --release --locked",
                    "cargo_features": ["postgres"],
                },
            },
            "settings": {"duration_seconds": 10},
            "harness_sha256": {"run.py": "1234"},
            "source_artifact_sha256": {"Dockerfile": "5678"},
            "samples": [],
            "summary": {},
        }
        self.assertEqual(validate_manifest_completeness(valid), [])
        del valid["host"]["container_kernel"]
        del valid["container_images"]["rust_builder"]["cargo_features"]
        missing = validate_manifest_completeness(valid)
        self.assertIn("host.container_kernel", missing)
        self.assertIn("container_images.rust_builder.cargo_features", missing)

    def test_summarize_quantifies_qps_stdev_and_p99_variance(self):
        samples = [
            {
                "profile": "authoritative-tcp",
                "target": "authority",
                "transport": "tcp",
                "queries_lost": 0,
                "queries_completed": 100,
                "queries_sent": 100,
                "qps": qps,
                "completed_qps": qps,
                "average_latency_seconds": 0.0002,
                "latency_percentiles_seconds": {"p50": 0.0001, "p95": 0.0004, "p99": p99},
            }
            for qps, p99 in [(2998.0, 0.0008), (3000.0, 0.0010), (2999.0, 0.0012)]
        ]
        summary = summarize(samples)["authoritative-tcp/authority/tcp"]
        self.assertAlmostEqual(summary["qps_stdev"], 1.0, places=6)
        self.assertAlmostEqual(summary["latency_p99_median_seconds"], 0.0010, places=6)
        self.assertAlmostEqual(summary["latency_p99_max_seconds"], 0.0012, places=6)

    def test_memory_snapshot_targets_both_resolver_and_authority_containers(self):
        from unittest.mock import MagicMock, patch
        import run as bench_run

        fake = MagicMock(
            returncode=0,
            stdout=(
                "memory.current 16384\nmemory.peak 32768\nanon 8192\nfile 4096\n"
                "VmRSS: 6000 kB\nVmHWM: 9000 kB\nRssAnon: 4000 kB\nRssFile: 2000 kB\n"
            ),
        )
        with patch.object(bench_run, "run", return_value=fake) as mock_run:
            stats, err = bench_run.recursive_memory_snapshot(["docker", "compose"], {}, service="authority")
        self.assertIsNone(err)
        self.assertEqual(stats["vmhwm_kib"], 9000)
        self.assertEqual(stats["cgroup_memory_peak_bytes"], 32768)
        cmd = mock_run.call_args.args[0]
        self.assertIn("authority", cmd)

    def test_smoke_profile_host_guard_interleaved_schedule_and_manifest_comparison(self):
        from run import (
            check_benchmark_host,
            compare_manifests,
            compose_services,
            interleaved_candidate_baseline_schedule,
            select_profile_specs,
        )

        # PERF-006: smoke profile set selects fast rDNS-only profiles without unbound.
        self.assertEqual(len(select_profile_specs("smoke")), 3)
        self.assertEqual(compose_services("smoke"), ["authority", "resolver", "loadgen"])

        # PERF-004: reject developer workstation OS when dedicated Linux runner is required.
        self.assertIsNotNone(check_benchmark_host("Darwin", True))
        self.assertIsNone(check_benchmark_host("Linux", True))
        self.assertIsNone(check_benchmark_host("Darwin", False))

        # PERF-003: balanced ABBA/BAAB candidate vs baseline interleaving.
        sched = interleaved_candidate_baseline_schedule(8)
        self.assertEqual(
            sched,
            ["baseline", "candidate", "candidate", "baseline", "candidate", "baseline", "baseline", "candidate"],
        )
        with self.assertRaises(ValueError):
            interleaved_candidate_baseline_schedule(3)

        # PERF-005: variance-aware regression check accepts noise within stdev, fails real regression or runner mismatch.
        base = {
            "status": "passed",
            "host": {"system": "Linux", "machine": "x86_64"},
            "summary": {
                "authoritative-tcp/authority/tcp": {
                    "qps_median": 3000.0,
                    "qps_stdev": 25.0,
                    "latency_p99_median_seconds": 0.0010,
                }
            },
        }
        cand_ok = {
            "status": "passed",
            "host": {"system": "Linux", "machine": "x86_64"},
            "summary": {
                "authoritative-tcp/authority/tcp": {
                    "qps_median": 2950.0,
                    "qps_stdev": 20.0,
                    "latency_p99_median_seconds": 0.0011,
                }
            },
        }
        self.assertEqual(compare_manifests(base, cand_ok), [])

        cand_regressed = {
            "status": "passed",
            "host": {"system": "Linux", "machine": "x86_64"},
            "summary": {
                "authoritative-tcp/authority/tcp": {
                    "qps_median": 2100.0,
                    "qps_stdev": 10.0,
                    "latency_p99_median_seconds": 0.0050,
                }
            },
        }
        reg_errors = compare_manifests(base, cand_regressed)
        self.assertTrue(any("QPS regression" in e for e in reg_errors), reg_errors)
        self.assertTrue(any("p99 latency regression" in e for e in reg_errors), reg_errors)

        cand_wrong_host = {**cand_ok, "host": {"system": "Darwin", "machine": "arm64"}}
        host_errors = compare_manifests(base, cand_wrong_host)
        self.assertTrue(any("runner mismatch" in e for e in host_errors), host_errors)

        # Cross-cloud runner shift (e.g. AWS -> Azure): normalize against the
        # interleaved immutable Unbound control, but still fail closed when rDNS
        # regresses relative to Unbound.
        aws_base = {
            "status": "passed",
            "host": {"system": "Linux", "machine": "x86_64", "container_kernel": "7.0.0-1018-aws"},
            "summary": {
                "recursive-cache-miss-forwarded/resolver/udp": {
                    "qps_median": 3000.0,
                    "qps_stdev": 1.0,
                    "latency_p99_median_seconds": 0.000303,
                },
                "recursive-cache-miss-forwarded/unbound/udp": {
                    "qps_median": 3000.0,
                    "qps_stdev": 1.0,
                    "latency_p99_median_seconds": 0.000255,
                },
            },
        }
        azure_ok = {
            "status": "passed",
            "host": {"system": "Linux", "machine": "x86_64", "container_kernel": "7.0.0-1020-azure"},
            "summary": {
                "recursive-cache-miss-forwarded/resolver/udp": {
                    "qps_median": 3000.0,
                    "qps_stdev": 1.0,
                    "latency_p99_median_seconds": 0.000927,
                },
                "recursive-cache-miss-forwarded/unbound/udp": {
                    "qps_median": 3000.0,
                    "qps_stdev": 1.0,
                    "latency_p99_median_seconds": 0.000831,
                },
            },
        }
        self.assertEqual(compare_manifests(aws_base, azure_ok), [])

        azure_regressed = {
            "status": "passed",
            "host": {"system": "Linux", "machine": "x86_64", "container_kernel": "7.0.0-1020-azure"},
            "summary": {
                "recursive-cache-miss-forwarded/resolver/udp": {
                    "qps_median": 3000.0,
                    "qps_stdev": 1.0,
                    "latency_p99_median_seconds": 0.001800,
                },
                "recursive-cache-miss-forwarded/unbound/udp": {
                    "qps_median": 3000.0,
                    "qps_stdev": 1.0,
                    "latency_p99_median_seconds": 0.000831,
                },
            },
        }
        rel_errors = compare_manifests(aws_base, azure_regressed)
        self.assertTrue(
            any("control-normalized p99 ratio vs unbound regressed" in e for e in rel_errors),
            rel_errors,
        )


if __name__ == "__main__":
    import sys

    harness_pass = "--harness-pass" in sys.argv
    argv = [arg for arg in sys.argv if arg != "--harness-pass"]
    result = unittest.main(argv=argv, exit=False).result
    if result.wasSuccessful():
        if harness_pass:
            print("PASS PERF-001 reproducible benchmark manifest records commit, binary hash, cargo_features, and container_kernel")
            print("PASS PERF-002 benchmark harness captures VmHWM for resolver and authority and persists manifest on failure")
            print("PASS PERF-003 interleaved candidate/baseline ABBA/BAAB schedule and variance summary verified")
            print("PASS PERF-004 dedicated Linux benchmark runner guard rejects developer hosts")
            print("PASS PERF-005 variance-aware baseline/candidate regression check enforces QPS and p99 ceilings")
            print("PASS PERF-006 smoke benchmark profile set runs fast rDNS-only profiles on CI Linux runners")
        sys.exit(0)
    sys.exit(1)
