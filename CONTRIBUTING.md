# Contributing to Axiom OS

Thanks for helping. Axiom OS is a trust layer with four fail-closed properties: boot integrity, command authenticity, audit completeness, and update integrity. Changes that weaken those properties will not be merged.

## Security bugs

Report them privately, as described in [SECURITY.md](SECURITY.md). Do not open a public issue for an unfixed integrity bypass.

## Development setup

You need Rust 1.85 or newer. No hardware is required for the host suite.

```bash
cd rust
cargo test --workspace
cargo test -p axkey --features tpm2 --lib
```

Before a pull request, run:

```bash
./scripts/ci-local.sh
```

That mirrors the GitHub Actions rust job: formatting, clippy, tests, the TPM 2.0 simulator feature, and `cargo-deny` when it is installed. `./scripts/ci-local.sh --sec` also runs the host SEC harness. `./scripts/ci-local.sh --skip-deny` skips the advisory check.

QEMU and CM4 image builds are optional and slow. See the build section in [README.md](README.md). Use `AXIOM_BB_THREADS=2` unless you know the machine has RAM to spare.

## Design rules

1. Keep the dependency order: `axkey`, then verified boot, then `axsign`, then `axld` / `axverify`, then `axota`.
2. Do not add an unsigned command path or an ungated update "for convenience."
3. Software keys stay lab-only. The production image must keep rejecting them.
4. Prefer a small diff. A new dependency needs a reason, and `cargo deny` must stay clean for the workspace.
5. If you change a status claim, update the README so it still matches what the code and tests show. Do not mark a hardware check done from a host test.

## Pull requests

1. Branch from `main`.
2. Run `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
3. Add or update tests when behavior changes.
4. Do not commit secrets, Yocto build directories, `perf-out/`, or key stores.

### Commit messages

Use a short imperative subject that says why the change exists.

### License

By contributing, you agree that your work is submitted under the [Apache-2.0](LICENSE) license. A `Signed-off-by:` trailer is appreciated and not required.

## Questions

Open a GitHub issue for design questions that are not security vulnerabilities.
