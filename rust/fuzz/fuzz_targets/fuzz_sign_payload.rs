#![no_main]
use axiom_types::SignPayload;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 16 {
        return;
    }
    let sp = SignPayload {
        message: data[8..].to_vec(),
        nonce: u64::from_le_bytes(data[..8].try_into().unwrap()),
        device_id: "fuzz".into(),
        timestamp_unix: 0,
    };
    let _ = sp.encode();
});
