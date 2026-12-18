# Axiom OS

Axiom OS is an open-source trust layer for small civilian drones, field sensors, and other edge devices. It sits beside the vehicle or device software — it is not a flight stack, a motor controller, or a farm-management app — and checks that boot, commands, audit logs, and updates are intact.

It is for teams who ship devices they cannot stand next to: farming cooperatives, NGOs, field labs, university groups, EV retrofit projects, and people building embedded vehicle controllers. The same core runs in QEMU, on a Raspberry Pi Compute Module 4 image, and as host-side tools for CAN and MAVLink experiments.

**License:** [Apache-2.0](LICENSE)

Development started in private on 30 September 2026. This repository is the first public release. It contains the source required to build, test, and run the prototype. Design notes and lab logs are not included.

## What it checks

| Property | What it means | How |
|---|---|---|
| Boot integrity | The image that starts is the image that was signed | dm-verity and a signed U-Boot FIT |
| Command authenticity | Unsigned or replayed commands are dropped | `axsign` — Ed25519 over a MAVLink v2 envelope, with a monotonic nonce window |
| Audit completeness | A deleted or reordered log event is detectable | `axld` Merkle ledger and `axverify` |
| Update integrity | An update the manufacturer did not sign is rejected | `axota` allowlist and manufacturer signature |

`axkey` holds keys. A software key store is for the lab. The production image recipe refuses that store. A TPM 2.0 path exists and is tested against a simulator; a TPM on real hardware has not been validated in this tree.

`axconsole` is a local REST gateway for status, the audit chain, OTA checks, and public key fingerprints. It does not read private key material.

## Status

This is a working prototype.

- **QEMU verified boot is implemented.** `yocto/meta-axiom-qemu` builds an image that boots through U-Boot, a signed FIT, and dm-verity. `scripts/sec-001-tamper-rootfs.sh` and `scripts/sec-002-unsigned-fit.sh` are the checks. This tree does not include the lab session logs.
- **Raspberry Pi CM4 image recipes are included.** `yocto/meta-axiom-rpi` builds lab and verified-boot images. This tree does not record a flash or boot on CM4 hardware. Offline artifact checks are not verified boot on a device.
- **EV and CAN work is host and simulator only.** SocketCAN framing and a QEMU CAN simulator are in the tree. There is no vehicle-bench evidence and no safety-case claim.
- **A live ledger anchor is optional.** `axld` can submit anchors through an opt-in IOTA client. This tree does not show a successful funded network submission.
- **Software keys are lab-only.** `axiom-image-prod` fails the build if a service is allowed to use them.
- **Reproducible production image build:** two `cleansstate` builds of `axiom-image-prod` under `SOURCE_DATE_EPOCH=1796822400` produced the same sha256 `4e806819dba573a75dcc7297caa4f5cdd2820e69e3a6f820f9c9987eac1ad0af`. See [public evidence](docs/compliance/evidence/prod/README.md). This is host build evidence, not device evidence.

Host tests show that the logic holds on a development machine. They do not show resistance to a physical attacker.

## Layout

```
rust/crates/     Trust services
rust/fuzz/       libFuzzer targets for signing payloads and Merkle roots
yocto/           Distro, QEMU image, CM4 image, UAV / energy / robotics profiles
scripts/         Image builds, demos, and the SEC probe harness
tests/           Host security and terminal checks
```

Rust workspace crates: `axiom-types`, `axiom-ports`, `axiom-config`, `axiom-ipc`, `axkey`, `axld`, `axsign`, `axota`, `axverify`, `axctl`, `axiom-demo`, `axconsole`.

The SEC harness covers probes SEC-001 through SEC-013, plus later production-image checks. The map is [tests/security/README.md](tests/security/README.md).

## Build and test

Rust 1.85 or newer matches CI. These commands do not need hardware.

```bash
cd rust
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p axkey --features tpm2 --lib
```

`./scripts/ci-local.sh` runs that set, plus a small shell regression. Add `--sec` to run `./scripts/run-security-tests.sh`. `cargo-deny` is part of CI (`cargo install cargo-deny --locked`); pass `--skip-deny` locally if it is not installed.

The TPM ESAPI build (`cargo build -p axkey --features tpm2-esapi`) needs `libtss2-dev` and `pkg-config`. It compiles the TPM integration; it does not talk to a hardware TPM.

Fuzz targets live in `rust/fuzz` (`fuzz_sign_payload`, `fuzz_merkle`) and are not part of `cargo test --workspace`. They need `cargo-fuzz`.

Optional host baselines write JSON under `perf-out/` (gitignored) when you set `AXIOM_PERF_N`. CI uploads that output as a build artifact and does not commit it.

### QEMU image

The first Yocto build is long. Host packages: `./scripts/install-yocto-host-deps.sh`. Scarthgap is the release the setup script clones.

```bash
./scripts/stage-trust-services.sh
./scripts/setup-yocto-scarthgap.sh
AXIOM_BB_THREADS=2 ./scripts/bitbake-qemu-image.sh
./scripts/demo-qemu.sh
```

`stage-trust-services.sh` must be re-run after Rust changes. The image recipe installs the staged binaries; it does not rebuild them. Keep `AXIOM_BB_THREADS` low on machines with limited RAM.

### CM4 image

```bash
./scripts/setup-yocto-cm4.sh
AXIOM_BB_THREADS=2 ./scripts/bitbake-cm4-image.sh
AXIOM_BB_THREADS=2 ./scripts/bitbake-cm4-p1-image.sh
./scripts/sec-p1-cm4-artifacts.sh
```

The lab image is not the verified-boot image. The P1 WIC is the one with a signed FIT and dm-verity. Offline checks are not a substitute for booting the board.

## Contributing

Changes go through a pull request to `main`. See [CONTRIBUTING.md](CONTRIBUTING.md) for reviews, CI, DCO sign-off, branch names, and how to run the tests. Community standards are in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Copyright 2026 Axiom OS Project. Licensed under the [Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE).
