use rdns_server::auth::zone::Zone;
use rdns_server::protocol::name::DnsName;
use rdns_server::protocol::rdata::{RData, SoaData};
use rdns_server::protocol::record::{RecordClass, RecordType, ResourceRecord};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::hint::black_box;
use std::process::Command;
use std::time::Instant;

const DEFAULT_SIZES: &[usize] = &[4_096, 8_192, 16_384];
const DEFAULT_REPETITIONS: usize = 7;
const MAX_DOUBLING_RATIO: f64 = 3.0;

struct Options {
    sizes: Vec<usize>,
    repetitions: usize,
    output: Option<String>,
    allow_dirty: bool,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("zone-build-bench: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let options = parse_options()?;
    let repo = repo_root()?;
    let source_commit = git_output(&repo, &["rev-parse", "HEAD"])?;
    let dirty = !git_output(&repo, &["status", "--porcelain"])?.is_empty();
    if dirty && !options.allow_dirty {
        return Err(
            "source tree is dirty; commit the candidate or pass --allow-dirty for diagnostics"
                .into(),
        );
    }
    if options.sizes.len() < 2 || options.sizes.contains(&0) {
        return Err("provide at least two positive --sizes values".into());
    }
    for pair in options.sizes.windows(2) {
        if pair[1] != pair[0] * 2 {
            return Err("adjacent sizes must double exactly for the quadratic-growth gate".into());
        }
    }
    if options.repetitions < 3 {
        return Err("--repetitions must be at least 3".into());
    }

    let executable = env::current_exe().map_err(|error| error.to_string())?;
    let executable_sha256 = sha256_file(&executable)?;
    let workload_sha256 = sha256_bytes(
        serde_json::to_vec(&json!({"sizes": options.sizes, "repetitions": options.repetitions, "distributions": ["unique-rrset", "bounded-rrset-128"]}))
            .map_err(|error| error.to_string())?,
    );
    let prediction = format!(
        "Before measurement: both zone-build profiles should have median doubling ratios below {MAX_DOUBLING_RATIO:.2}; a global scan of prior records should approach 4x when N doubles and fail."
    );

    let mut profiles = Vec::new();
    let mut passed = true;
    for (name, group_size) in [("unique-rrset", 1usize), ("bounded-rrset-128", 128usize)] {
        let mut samples = Vec::new();
        for &size in &options.sizes {
            let records = make_records(size, group_size)?;
            let mut durations = Vec::with_capacity(options.repetitions);
            for repetition in 0..=options.repetitions {
                let elapsed = build_once(&records)?;
                if repetition < 1 {
                    black_box(elapsed);
                    continue;
                }
                durations.push(elapsed.as_nanos() as u64);
            }
            durations.sort_unstable();
            let median_ns = durations[durations.len() / 2];
            samples.push(json!({
                "records": size,
                "warmups": 1,
                "repetitions": durations.len(),
                "samples_ns": durations,
                "median_ns": median_ns,
            }));
        }
        let medians: Vec<u64> = samples
            .iter()
            .map(|sample| sample["median_ns"].as_u64().unwrap())
            .collect();
        let ratios: Vec<f64> = medians
            .windows(2)
            .map(|pair| pair[1] as f64 / pair[0].max(1) as f64)
            .collect();
        let profile_passed = ratios.iter().all(|ratio| *ratio <= MAX_DOUBLING_RATIO);
        passed &= profile_passed;
        profiles.push(json!({
            "distribution": name,
            "rrset_group_size": group_size,
            "median_doubling_ratios": ratios,
            "max_allowed_doubling_ratio": MAX_DOUBLING_RATIO,
            "status": if profile_passed { "passed" } else { "failed" },
            "samples": samples,
        }));
    }

    let report = json!({
        "schema_version": 1,
        "benchmark": "zone-build-complexity",
        "prediction": prediction,
        "source_commit": source_commit,
        "working_tree_dirty": dirty,
        "binary_path": executable,
        "binary_sha256": executable_sha256,
        "workload_sha256": workload_sha256,
        "host": {
            "os": env::consts::OS,
            "architecture": env::consts::ARCH,
            "logical_cpus": std::thread::available_parallelism().map(|value| value.get()).ok(),
            "rustc": Command::new("rustc").arg("-Vv").output().ok().map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned()),
        },
        "measurement": {
            "sizes": options.sizes,
            "repetitions_excluding_warmup": options.repetitions,
            "warmups_per_size": 1,
            "timed_scope": "Zone::new plus Zone::add_record for preconstructed records; RDATA codec and record generation excluded",
            "complexity_gate": "every adjacent size doubling must have median wall-time ratio <= max_doubling_ratio",
        },
        "profiles": profiles,
        "status": if passed { "passed" } else { "failed" },
    });
    let output = serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?;
    if let Some(path) = options.output {
        if let Some(parent) = std::path::Path::new(&path).parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|error| format!("create {parent:?}: {error}"))?;
        }
        fs::write(&path, format!("{output}\n"))
            .map_err(|error| format!("write {path}: {error}"))?;
        println!("wrote {path}");
    } else {
        println!("{output}");
    }
    if !passed {
        return Err("zone-build complexity threshold exceeded".into());
    }
    Ok(())
}

fn parse_options() -> Result<Options, String> {
    let mut sizes = DEFAULT_SIZES.to_vec();
    let mut repetitions = DEFAULT_REPETITIONS;
    let mut output = None;
    let mut allow_dirty = false;
    let mut args = env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--sizes" => {
                sizes = args.next().ok_or("--sizes requires a comma-separated list")?
                    .split(',').map(|value| value.parse().map_err(|_| format!("invalid size: {value}")))
                    .collect::<Result<Vec<usize>, String>>()?;
            }
            "--repetitions" => repetitions = args.next().ok_or("--repetitions requires a value")?
                .parse().map_err(|_| "invalid repetition count")?,
            "--output" => output = Some(args.next().ok_or("--output requires a path")?),
            "--allow-dirty" => allow_dirty = true,
            "--help" | "-h" => return Err("usage: zone-build-bench [--sizes 4096,8192,16384] [--repetitions 7] [--output report.json] [--allow-dirty]".into()),
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Options {
        sizes,
        repetitions,
        output,
        allow_dirty,
    })
}

fn make_records(size: usize, group_size: usize) -> Result<Vec<ResourceRecord>, String> {
    (0..size)
        .map(|index| {
            let owner = if group_size == 1 {
                index
            } else {
                index / group_size
            };
            let name = DnsName::from_str(&format!("host-{owner}.bench.example"))
                .map_err(|error| error.to_string())?;
            Ok(ResourceRecord {
                name,
                rtype: RecordType::A,
                rclass: RecordClass::IN,
                ttl: 300,
                rdata: RData::A(std::net::Ipv4Addr::new(
                    10,
                    ((index >> 16) & 255) as u8,
                    ((index >> 8) & 255) as u8,
                    (index & 255) as u8,
                )),
            })
        })
        .collect::<Result<Vec<_>, String>>()
        .and_then(|records| {
            if records.len() == size {
                Ok(records)
            } else {
                Err("record generation count mismatch".into())
            }
        })
}

fn build_once(records: &[ResourceRecord]) -> Result<std::time::Duration, String> {
    let origin = DnsName::from_str("bench.example").map_err(|error| error.to_string())?;
    let soa = SoaData {
        mname: DnsName::from_str("ns.bench.example").map_err(|error| error.to_string())?,
        rname: DnsName::from_str("hostmaster.bench.example").map_err(|error| error.to_string())?,
        serial: 1,
        refresh: 3600,
        retry: 900,
        expire: 604800,
        minimum: 300,
    };
    let start = Instant::now();
    let mut zone = Zone::new(origin, soa, 3600);
    for record in records {
        zone.add_record(record.clone())
            .map_err(|error| error.to_string())?;
    }
    black_box(zone.record_count());
    Ok(start.elapsed())
}

fn repo_root() -> Result<std::path::PathBuf, String> {
    let executable = env::current_exe().map_err(|error| error.to_string())?;
    let mut candidate = executable.as_path();
    while let Some(parent) = candidate.parent() {
        if parent.join("Cargo.toml").is_file() && parent.join("SPECS.md").is_file() {
            return Ok(parent.to_path_buf());
        }
        candidate = parent;
    }
    Err("could not locate repository root from executable path".into())
}

fn git_output(repo: &std::path::Path, arguments: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(arguments)
        .current_dir(repo)
        .output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn sha256_file(path: &std::path::Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|error| format!("read binary hash: {error}"))?;
    Ok(sha256_bytes(bytes))
}

fn sha256_bytes(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes.as_ref()))
}
