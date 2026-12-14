#![no_main]

use libfuzzer_sys::fuzz_target;
use rdns_server::auth::zone_parser::parse_zone_file;
use rdns_server::protocol::name::DnsName;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TemporaryZone(PathBuf);

impl Drop for TemporaryZone {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fuzz_target!(|data: &[u8]| {
    let id = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
    let directory =
        std::env::temp_dir().join(format!("rdns-fuzz-include-{}-{id}", std::process::id()));
    if fs::create_dir(&directory).is_err() {
        return;
    }
    let temporary_zone = TemporaryZone(directory.clone());
    let root_path = directory.join("root.zone");
    let child_path = directory.join("child.zone");
    let root = "$ORIGIN fuzz.invalid.\n$TTL 300\n@ IN SOA ns.fuzz.invalid. hostmaster.fuzz.invalid. 1 3600 900 604800 300\n@ IN NS ns.fuzz.invalid.\nns IN A 192.0.2.1\n$INCLUDE child.zone\n";
    if fs::write(&root_path, root).is_err() || fs::write(&child_path, data).is_err() {
        return;
    }
    if let Ok(origin) = DnsName::from_str("fuzz.invalid") {
        let _ = parse_zone_file(&root_path, &origin);
    }
    drop(temporary_zone);
});
