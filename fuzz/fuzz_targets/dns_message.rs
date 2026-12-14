#![no_main]

use libfuzzer_sys::fuzz_target;
use rdns_server::protocol::message::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = Message::decode(data) {
        let encoded = message.encode();
        let _ = Message::decode(&encoded);
    }
});
