use std::path::PathBuf;
use std::process::ExitCode;

use axiom_config::init_tracing;
use axverify::{
    verify_logs_with_outbox_and_expectations, verify_logs_with_public_keys_and_expectations,
    VerifyExpectations,
};
use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "axverify")]
struct Args {
    #[arg(long)]
    log: PathBuf,
    #[arg(long)]
    chain: PathBuf,
    #[arg(long)]
    key_store: Option<PathBuf>,
    #[arg(long, conflicts_with = "key_store")]
    anchor_public_key: Option<PathBuf>,
    #[arg(long, requires = "anchor_public_key")]
    device_public_key: Option<PathBuf>,
    /// Optional IOTA outbox JSONL (Gate C M1.2 remote cross-check).
    #[arg(long)]
    outbox: Option<PathBuf>,
    #[arg(long)]
    device: Option<String>,
    /// Pinned chain head "<batch_index>:<root_hex>" recorded off-device
    /// (AXIOM-SEC-009). A tail-truncated bundle fails this check.
    #[arg(long, value_name = "INDEX:ROOT_HEX")]
    expect_head: Option<String>,
    /// Minimum number of anchors the bundle must contain.
    #[arg(long)]
    min_anchors: Option<u64>,
}

/// Parse `--expect-head "<batch_index>:<root_hex>"`.
fn parse_expect_head(raw: &str) -> Result<(u64, String), String> {
    let (index, root) = raw
        .split_once(':')
        .ok_or_else(|| format!("--expect-head must be <batch_index>:<root_hex>, got {raw:?}"))?;
    let index: u64 = index
        .trim()
        .parse()
        .map_err(|_| format!("--expect-head batch index is not a number: {index:?}"))?;
    let decoded =
        hex::decode(root.trim()).map_err(|e| format!("--expect-head root is not hex: {e}"))?;
    if decoded.len() != 32 {
        return Err(format!(
            "--expect-head root must be 32 bytes (64 hex chars), got {} bytes",
            decoded.len()
        ));
    }
    // Store the caller-supplied spelling (case-insensitive compare downstream
    // via eq_ignore_ascii_case); normalize to lower-case for stable output.
    Ok((index, hex::encode(decoded)))
}

fn expectations_from(args: &Args) -> Result<VerifyExpectations, String> {
    let expect_head = match &args.expect_head {
        Some(raw) => Some(parse_expect_head(raw)?),
        None => None,
    };
    Ok(VerifyExpectations {
        expect_head,
        min_anchors: args.min_anchors,
        device_id: args.device.clone(),
    })
}

fn main() -> ExitCode {
    init_tracing();
    let args = Args::parse();
    let expectations = match expectations_from(&args) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let report = if let Some(path) = args.anchor_public_key.as_deref() {
        let result = (|| {
            let value = std::fs::read_to_string(path)
                .map_err(|e| format!("read anchor public key {}: {e}", path.display()))?;
            let bytes =
                hex::decode(value.trim()).map_err(|e| format!("decode anchor public key: {e}"))?;
            let anchor_key: [u8; axiom_types::PUBKEY_LEN] = bytes
                .try_into()
                .map_err(|_| "anchor public key must be exactly 32 bytes".to_string())?;
            let device_path = args.device_public_key.as_deref().ok_or_else(|| {
                "provide --device-public-key for event signature verification".to_string()
            })?;
            let device_value = std::fs::read_to_string(device_path)
                .map_err(|e| format!("read device public key {}: {e}", device_path.display()))?;
            let device_bytes = hex::decode(device_value.trim())
                .map_err(|e| format!("decode device public key: {e}"))?;
            let device_key: [u8; axiom_types::PUBKEY_LEN] = device_bytes
                .try_into()
                .map_err(|_| "device public key must be exactly 32 bytes".to_string())?;
            verify_logs_with_public_keys_and_expectations(
                &args.log,
                &args.chain,
                &anchor_key,
                &device_key,
                args.outbox.as_deref(),
                &expectations,
            )
            .map_err(|e| e.to_string())
        })();
        result
    } else if let Some(key_store) = args.key_store.as_deref() {
        verify_logs_with_outbox_and_expectations(
            &args.log,
            &args.chain,
            Some(key_store),
            args.outbox.as_deref(),
            &expectations,
        )
        .map_err(|e| e.to_string())
    } else {
        Err("provide --anchor-public-key for public verification".to_string())
    };

    match report {
        Ok(report) => {
            println!(
                "events={} anchors={} coverage_complete={} signatures_verified={} completeness_established={} ok={}",
                report.events_checked,
                report.anchors_checked,
                report.coverage_complete,
                report.signatures_verified,
                report.completeness_established,
                report.ok
            );
            if !report.completeness_established {
                eprintln!(
                    "WARNING: completeness vs tail truncation is NOT established;                      supply --expect-head <batch>:<root_hex> and/or --min-anchors <n>                      pinned off-device to detect a truncated tail"
                );
            }
            for g in &report.gaps {
                eprintln!("GAP: {g}");
            }
            if let Some(d) = args.device {
                println!("device={d}");
            }
            if report.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec009_expect_head_parses_and_normalizes() {
        let root = "AB".repeat(32);
        let (index, parsed) = parse_expect_head(&format!("3:{root}")).unwrap();
        assert_eq!(index, 3);
        assert_eq!(parsed, "ab".repeat(32));
    }

    #[test]
    fn sec009_expect_head_rejects_bad_forms() {
        for bad in ["3", "x:zz", "3:00", ":abcd", "3:"] {
            assert!(parse_expect_head(bad).is_err(), "{bad:?} must be refused");
        }
    }
}
