# Contributing to Axiom OS

Thanks for helping. Axiom OS is a trust layer with four fail-closed properties: boot integrity, command authenticity, audit completeness, and update integrity. Changes that weaken those properties will not be merged.

## Security bugs

Report them privately, as described in [SECURITY.md](SECURITY.md). Use GitHub private vulnerability reporting. Do not open a public issue, discussion, or pull request for an unfixed integrity bypass.

## Development setup

You need Rust 1.85 or newer. No hardware is required for the host suite.

From the repository root, the host tests are:

```bash
cd rust
cargo test --workspace
cargo test -p axkey --features tpm2 --lib
```

Before a pull request, run the local CI mirror from the repository root:

```bash
./scripts/ci-local.sh
```

That script follows [.github/workflows/ci.yml](.github/workflows/ci.yml):

| Check | Command |
|---|---|
| Terminal regression (`shell` job) | `sh tests/terminal/test-axiom-status-verity.sh` |
| Formatting (`rust` job) | `cargo fmt --all -- --check` (from `rust/`) |
| Clippy (`rust` job) | `cargo clippy --workspace --all-targets -- -D warnings` (from `rust/`) |
| Tests (`rust` job) | `cargo test --workspace` (from `rust/`) |
| TPM simulator feature (`rust` job) | `cargo test -p axkey --features tpm2 --lib` (from `rust/`) |
| TPM ESAPI build (`rust` job) | `cargo build -p axkey --features tpm2-esapi` when `pkg-config` can see `tss2-esapi`. CI installs `libtss2-dev` and `pkg-config` first. |
| Minimum supported Rust (`msrv-185` job) | `cargo check --locked --workspace` with Rust 1.85. The local script skips this when that toolchain is not installed. CI always runs it. |
| Advisories (`rust` job) | `cargo deny --workspace check` from `rust/`. CI runs `cargo deny check` with `--workspace` on `rust/Cargo.toml`. |

`./scripts/ci-local.sh --sec` also runs `./scripts/run-security-tests.sh`. `./scripts/ci-local.sh --skip-deny` skips the advisory check. CI does not skip it. Install the checker with `cargo install cargo-deny --locked` when you want the local run to include it.

The `perf-host` job is separate from `./scripts/ci-local.sh`. It runs the opt-in host baselines:

```bash
cd rust
AXIOM_PERF_N=1000 cargo test -p axsign --test axsign_can_perf -- --nocapture
AXIOM_PERF_N=1000 cargo test -p axld --test axld_append_perf -- --nocapture
```

The `sbom` job runs only when a tag is pushed (`cargo cyclonedx`). It does not run on pull requests.

QEMU and CM4 image builds are optional and slow. See the build section in [README.md](README.md). Use `AXIOM_BB_THREADS=2` unless you know the machine has RAM to spare.

## Design rules

1. Keep the dependency order: `axkey`, then verified boot, then `axsign`, then `axld` / `axverify`, then `axota`.
2. Do not add an unsigned command path or an ungated update "for convenience."
3. Software keys stay lab-only. The production image must keep rejecting them.
4. Prefer a small diff. A new dependency needs a reason, and `cargo deny` must stay clean for the workspace.
5. If you change a status claim, update the README so it still matches what the code and tests show. Do not mark a hardware check done from a host test.

## Pull requests

Every change goes through a pull request into `main`. Do not push commits directly to `main`.

A pull request is ready to merge when all of the following are true:

1. At least one approving review comes from a code owner. Owners are listed in [.github/CODEOWNERS](.github/CODEOWNERS).
2. CI is green. On a pull request the check names are `shell`, `msrv-185`, `rust`, `perf-host`, and `dco`. The first four are jobs in [.github/workflows/ci.yml](.github/workflows/ci.yml). `dco` is the Signed-off-by check in [.github/workflows/dco.yml](.github/workflows/dco.yml). `sbom` is not a pull request check.
3. The branch is up to date with `main`.
4. Review conversations are resolved.

Keep each pull request small and focused on one change. Split unrelated edits into separate pull requests.

New trust or crypto code needs tests in the same pull request. That includes signing, verification, nonces, key storage, the audit log, and update checks. Other behavior changes need a test when one can show the change.

Do not commit secrets, Yocto build directories, `perf-out/`, key stores, private keys, or allowlists that contain real hashes.

### Branch names

Branch from `main`. Name the branch `type/short-topic`. `type` is a Conventional Commits type: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `ci`, `build`, or `chore`.

Examples: `fix/nonce-window`, `docs/contributing`.

### Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/):

```text
type(scope): short imperative summary

Optional body that explains why the change exists.

Signed-off-by: Your Name <you@example.com>
```

`type` is one of `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `ci`, `build`, or `chore`. `scope` is optional, for example `axsign`, `axkey`, `yocto`, or `ci`. Write the subject in the imperative, keep it short, and do not end it with a period.

### Signed-off commits (DCO)

Every non-merge commit on the pull request must contain a `Signed-off-by` trailer. Add it when you commit:

```bash
git commit -s
```

`git commit -s` appends a trailer:

```text
Signed-off-by: Your Name <you@example.com>
```

That trailer is the Developer Certificate of Origin (DCO), documented at <https://developercertificate.org/>. By adding it, you state that you can submit the change under the Apache-2.0 license: you wrote it, or you received it with the right to pass it on, and you agree that the project may keep a public record of the contribution and redistribute it under that license. The trailer is not a cryptographic signature of the commit.

The `dco` check reads each non-merge commit in the pull request and fails if the trailer is missing. To add it to the latest commit, run `git commit --amend -s` and push the branch again. Do not force-push `main`.

## Questions

Open a GitHub issue for design questions that are not security vulnerabilities. Use the bug report or feature request form. Blank issues are disabled.

## License

By contributing, you agree that your work is submitted under the [Apache-2.0](LICENSE) license.
