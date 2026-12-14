#![no_main]

use libfuzzer_sys::fuzz_target;
use rdns_server::auth::zone_parser::parse_zone_str;
use rdns_server::protocol::name::DnsName;

fuzz_target!(|data: &[u8]| {
    if let Ok(source) = std::str::from_utf8(data) {
        if let Ok(origin) = DnsName::from_str("fuzz.invalid") {
            let _ = parse_zone_str(source, &origin);
        }
    }
});
