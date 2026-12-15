#![no_main]

use libfuzzer_sys::fuzz_target;
use rdns_server::protocol::message::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = Message::decode(data)
        && let Ok(encoded) = message.try_encode()
    {
        let roundtrip = Message::decode(&encoded)
            .expect("every encoded message produced by Message::decode must decode back");
        assert_eq!(roundtrip.header, message.header);
        assert_eq!(roundtrip.questions, message.questions);
        assert_eq!(roundtrip.answers, message.answers);
        assert_eq!(roundtrip.authority, message.authority);
        assert_eq!(roundtrip.additional, message.additional);
        assert_eq!(roundtrip.edns, message.edns);
        let reencoded = roundtrip
            .try_encode()
            .expect("round-tripped message must re-encode identically");
        assert_eq!(reencoded, encoded);
    }
});
