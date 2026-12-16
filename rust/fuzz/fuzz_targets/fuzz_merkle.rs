#![no_main]
use axiom_types::{merkle_root, sha256_bytes};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut leaves = Vec::new();
    for chunk in data.chunks(32) {
        let mut buf = [0u8; 32];
        let n = chunk.len().min(32);
        buf[..n].copy_from_slice(&chunk[..n]);
        leaves.push(sha256_bytes(&buf));
        if leaves.len() >= 16 {
            break;
        }
    }
    let _ = merkle_root(&leaves);
});
