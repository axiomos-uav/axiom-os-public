# S8-T1 Reproducible Build Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove that `axiom-image-prod` in `axiom-os-public` rebuilds byte-identically under a pinned `SOURCE_DATE_EPOCH`, and publish the result as public-safe supply-chain evidence for GAP-SUPPLY-01.

**Architecture:** The reproducible-build harness already exists at `scripts/reproducible-build.sh` in this tree; this plan does **not** recreate it. Three deliverables, each independently testable: (1) verify harness behavior and build preconditions on a clean feature branch, (2) run two `cleansstate` builds and capture both squashfs hashes, (3) publish a minimal public evidence file, a one-row public GAP register, and a README status link. No Rust source and no Yocto recipe changes are planned; the prod recipe is review-only unless a concrete defect is found.

**Tech Stack:** Bash, Yocto/BitBake (Scarthgap), `axiom-image-prod`, `sha256sum`, `SOURCE_DATE_EPOCH`, Docker-based prod binary staging, GitHub PR workflow with DCO sign-off.

**Spec:** S8-T1 handoff requirements supplied in the task context. This plan is self-contained for the public tree; related planning and compliance records outside this repository are context only.

## Global Constraints

- Target repository is `axiom-os-public` (this repository), default branch `main`, remote `origin`. Do not use a private `master` branch or an alternative remote from the handoff.
- `./scripts/ci-local.sh --sec` must exit 0 after every commit. No `--skip-deny`.
- Softkey = lab/eval only; the prod image must keep rejecting it (`profile=prod`, `features=axkey/tpm2-esapi,no-softkey`, `AXIOM_ALLOW_SOFTKEY=0`).
- Host/simulator/build evidence is never reported as CM4 metal, TPM hardware, or production-device evidence.
- No destructive git operations and no merges without explicit confirmation. Work on a feature branch; open a PR into `main`.
- Every commit needs a DCO trailer: use `git commit -s`.
- Reproducible build steps themselves must not need network access or timestamps that change between the two builds. Network is allowed only in the one-time `setup-yocto-cm4.sh` bootstrap.
- Pin `SOURCE_DATE_EPOCH=1796822400` (the value already defaulted by the script). The handoff's example value `1734412800` is not used.
- `MACHINE=raspberrypi4-64`, build tree `yocto/build-cm4`, image `axiom-image-prod`, comparison artifact `${BUILD}/tmp/deploy/images/raspberrypi4-64/axiom-image-prod-raspberrypi4-64.rootfs.squashfs` (stable symlink).
- FIT signing keys are owner-controlled. Do not auto-generate keys (`FIT_GENERATE_KEYS = "0"`), do not commit keys, and do not copy keys from another checkout into this tree without explicit owner confirmation.
- Do not publish private evidence content, private hashes, or the private GAP register into this tree. Public evidence contains only this run.

## Review Focus

1. **Stale dated artifacts from earlier builds** — hashing a glob could silently hash the wrong squashfs. A reader expects the two hashes to come from the current image only. Pinned in Task 1, step 3 (stable symlink, no glob) and Task 2, step 3.
2. **Lab-staged binaries in a prod build** — the prod recipe fails closed on non-prod metadata; a reader expects the evidence to state exactly which binaries were staged. Pinned in Task 1, step 8 (`BUILD-METADATA` values) and Task 3, step 1 (record them).
3. **Missing or auto-generated FIT signing keys** — prod requires owner-provisioned keys and forbids generation; a reader expects the run to stop, not invent keys. Pinned in Task 1, step 7 (owner confirmation gate).
4. **Epoch drift between builds** — different epochs invalidate the comparison; a reader expects the exact value in the evidence. Pinned in Task 2, step 1 (record epoch and commit) and Task 3, step 1.
5. **Delta silently reported as PASS** — a reader expects a hash mismatch to fail closed unless explicitly acknowledged. Pinned in Task 1, step 4 (default `AXIOM_REPRO_ALLOW_DELTA=0`, FAIL exits 1) and Task 2, step 4 (stop on FAIL; no automatic opt-in).

---

## File Structure

| File | Responsibility | Action |
|---|---|---|
| `scripts/reproducible-build.sh` | Two `cleansstate` builds, pinned epoch, symlink-based hash comparison, fail-closed delta handling | Review; edit only if steps 2–3 of Task 1 find a defect |
| `yocto/meta-axiom/recipes-core/images/axiom-image-prod.bb` | Prod policy; source of non-determinism review | Review only, no edit |
| `yocto/meta-axiom/conf/verity-fit.inc` | FIT signing defaults; prod override lives in the recipe | Review only, no edit |
| `docs/superpowers/plans/2026-12-18-axiom-s8-t1-reproducible-build.md` | This plan | Create (done at planning time); commit in Task 1 |
| `docs/compliance/evidence/prod/README.md` | Public-safe record of this run | Create in Task 3 |
| `docs/compliance/GAP_REGISTER.md` | Public subset: one GAP-SUPPLY-01 row | Create in Task 3 |
| `README.md` | One status line linking the public evidence | Modify in Task 3 |
| `yocto/build-cm4/**`, `yocto/meta-axiom/recipes-core/axiom-trust/files/bins/**` | Build tree, staged binaries, logs, FIT keys | Gitignored; never committed |

---

### Task 1: Verify the harness and build preconditions

**Files:**
- Review: `scripts/reproducible-build.sh`
- Review: `yocto/meta-axiom/recipes-core/images/axiom-image-prod.bb`
- Review: `yocto/meta-axiom/conf/verity-fit.inc`
- Commit: `docs/superpowers/plans/2026-12-18-axiom-s8-t1-reproducible-build.md`

**Interfaces:**
- Consumes: clean `main` at a recorded commit; existing script contract (`SOURCE_DATE_EPOCH` default `1796822400`, stable deploy symlink, `AXIOM_REPRO_ALLOW_DELTA` default `0`).
- Produces: feature branch with the plan committed, verified host tools, an initialized build tree, owner-confirmed FIT keys, and prod-staged binaries with exact `BUILD-METADATA` values consumed by Task 2 and recorded by Task 3.

- [ ] **Step 1: Create the feature branch from a clean main**

Run:
```bash
cd "$(git rev-parse --show-toplevel)"
git status --short
git switch main
git switch -c docs/s8-t1-reproducible-build
git rev-parse HEAD
```
Expected: `git status --short` prints nothing; branch is `docs/s8-t1-reproducible-build`; HEAD sha is recorded for the evidence file.

- [ ] **Step 2: Commit the plan document so the worktree stays clean for staging**

Run:
```bash
git add docs/superpowers/plans/2026-12-18-axiom-s8-t1-reproducible-build.md
git commit -s -m "docs(s8): add S8-T1 reproducible-build plan"
git status --short
```
Expected: one commit with a `Signed-off-by` trailer; empty status output. `stage-trust-services.sh` records `worktree=clean`, and the prod recipe rejects `worktree=dirty`.

- [ ] **Step 3: Assert the script hashes the stable deploy symlink, not a dated glob**

Run:
```bash
grep -nF 'rootfs.squashfs' scripts/reproducible-build.sh
! grep -nE 'rootfs-\*\+\.squashfs|rootfs-\*\.squashfs' scripts/reproducible-build.sh
```
Expected: a `SQUASHFS_LINK=...rootfs.squashfs` line and a `sha256sum "$SQUASHFS_LINK"` call; no glob, and `stat -c '%A' scripts/reproducible-build.sh` already prints `-rwx...` (the file is executable in this tree). If absent, edit only those lines in `scripts/reproducible-build.sh` to use the symlink, run `chmod +x scripts/reproducible-build.sh`, commit that repair immediately with `git commit -s -m "fix(s8): harden reproducible-build harness (S8-T1)"`, then re-run this check. The immediate commit keeps `worktree=clean` for Task 1, step 8.

- [ ] **Step 4: Assert delta handling fails closed by default**

Run:
```bash
grep -nF 'AXIOM_REPRO_ALLOW_DELTA:-0' scripts/reproducible-build.sh
grep -nF 'REPRODUCIBLE BUILD FAIL' scripts/reproducible-build.sh
grep -nF 'exit 1' scripts/reproducible-build.sh
```
Expected: `:-0` default, a FAIL branch, and `exit 1` in that branch. If missing, restore them in `scripts/reproducible-build.sh`, commit that repair immediately with `git commit -s -m "fix(s8): harden reproducible-build harness (S8-T1)"`, and re-run the check. Do not change a DELTA into a PASS.

- [ ] **Step 5: Review the prod recipe and FIT defaults for obvious non-determinism**

Run:
```bash
git grep -nE 'date|mtime|random|uuid|GENERATE_KEYS' -- \
  yocto/meta-axiom/recipes-core/images/axiom-image-prod.bb \
  yocto/meta-axiom/conf/verity-fit.inc
```
Expected: `FIT_GENERATE_KEYS = "0"` and `AXIOM_FIT_SIGNING_REQUIRED = "1"` in the prod recipe; no timestamp/random content added by the recipe itself. Record any finding in the evidence file under "Recipe review". Do not edit these files unless a concrete non-deterministic source is found; if one is found, stop and report before editing.

- [ ] **Step 6: Assert host tools are reachable through the script's PATH**

Run:
```bash
PATH="$HOME/.local/axiom-host/bin:$PATH" sh -c 'for t in veritysetup chrpath diffstat; do command -v "$t"; done'
```
Expected: three absolute paths under `~/.local/axiom-host`. If any is missing, run `./scripts/install-yocto-host-deps.sh` and re-check. The script itself prepends `AXIOM_HOST_TOOLS/bin` and its `debroot/usr/bin`, so no global install is required when the tools live there.

- [ ] **Step 7: Assert or bootstrap the Yocto build tree**

Run:
```bash
[ -d yocto/poky ] && [ -d yocto/meta-openembedded ] && [ -d yocto/meta-raspberrypi ] && [ -f yocto/build-cm4/conf/local.conf ]
```
Expected: exit 0. If it fails, run `./scripts/setup-yocto-cm4.sh` once (this is the only allowed network step), then re-run the assertion. Then confirm BitBake resolves:
```bash
( PATH="$HOME/.local/axiom-host/bin:$PATH" && set +u && . yocto/poky/oe-init-build-env yocto/build-cm4 && set -u && command -v bitbake )
```
Expected: an absolute path to `bitbake`. Do not re-run bootstrap between the two builds.

- [ ] **Step 8: Confirm owner-provisioned FIT signing keys, then stage prod binaries**

Run (inspection only):
```bash
ls -l yocto/build-cm4/axiom-fit-keys/axiom-fit.key \
      yocto/build-cm4/axiom-fit-keys/axiom-fit.crt \
      yocto/build-cm4/axiom-fit-keys/axiom-fit-img.key \
      yocto/build-cm4/axiom-fit-keys/axiom-fit-img.crt
```
Expected: all four files exist with private keys mode `0600`. If they are missing, **stop and ask the owner** — do not generate keys and do not copy keys from another checkout without explicit confirmation.

Then stage:
```bash
AXIOM_STAGE_PROFILE=prod AXIOM_AXLD_IOTA_LIVE=0 ./scripts/stage-trust-services.sh
cat yocto/meta-axiom/recipes-core/axiom-trust/files/bins/BUILD-METADATA
```
Expected metadata lines exactly:
```text
profile=prod
features=axkey/tpm2-esapi,no-softkey
axld_iota_live=disabled
revision=<HEAD from step 1>
worktree=clean
```
If `revision` differs from HEAD or `worktree=dirty`, stop: re-stage from the current clean commit before building.

### Task 2: Run the two builds and capture the squashfs hashes

**Files:**
- Output (gitignored, never committed): `yocto/build-cm4/repro-s8-t1.log`
- No source changes.

**Interfaces:**
- Consumes: the verified environment and prod-staged binaries from Task 1.
- Produces: `HASH1`, `HASH2`, the outcome line (`PASS`, `FAIL`, or acknowledged `DELTA`), and the exact `SOURCE_DATE_EPOCH` used — all recorded in the log and consumed by Task 3.

- [ ] **Step 1: Record the run identity before building**

Run:
```bash
{
  echo "HEAD=$(git rev-parse HEAD)"
  echo "SOURCE_DATE_EPOCH=1796822400"
  echo "MACHINE=raspberrypi4-64"
  echo "IMAGE=axiom-image-prod"
  echo "AXIOM_REPRO_ALLOW_DELTA=${AXIOM_REPRO_ALLOW_DELTA:-0}"
} | tee yocto/build-cm4/repro-s8-t1.log
```
Expected: five lines in the log; no other epoch value appears anywhere in the run.

- [ ] **Step 2: Run the harness end to end**

Run:
```bash
set -o pipefail
./scripts/reproducible-build.sh 2>&1 | tee -a yocto/build-cm4/repro-s8-t1.log
```
Expected: two `cleansstate` + build cycles (30–45 min on a warm tree; longer if task caches were purged). The final line is `REPRODUCIBLE BUILD PASS: ...` or `REPRODUCIBLE BUILD FAIL: ...`. Let it finish; do not interrupt mid-build.

- [ ] **Step 3: Extract the two hashes and the outcome**

Run:
```bash
grep -E 'REPRODUCIBLE BUILD: (first|second) squashfs hash|REPRODUCIBLE BUILD (PASS|FAIL|DELTA)' \
  yocto/build-cm4/repro-s8-t1.log
sha256sum yocto/build-cm4/tmp/deploy/images/raspberrypi4-64/axiom-image-prod-raspberrypi4-64.rootfs.squashfs
```
Expected: exactly two distinct hash-report lines from the script (they may be equal), one outcome line, and a `sha256sum` result matching the second reported hash. Record all values for Task 3.

- [ ] **Step 4: Handle the outcome without forcing a pass**

If the outcome is PASS, continue to Task 3 with both hashes.

If the outcome is FAIL, **stop**: report both hashes and the log path, and do not set `AXIOM_REPRO_ALLOW_DELTA=1` automatically. Investigate the Task 5 review findings first (staged metadata revision, recipe/FIT inputs, epoch drift). Only after the owner explicitly accepts a known delta, re-run the full harness as:
```bash
echo "AXIOM_REPRO_ALLOW_DELTA=1 (owner-accepted delta)" | tee -a yocto/build-cm4/repro-s8-t1.log
set -o pipefail
AXIOM_REPRO_ALLOW_DELTA=1 ./scripts/reproducible-build.sh 2>&1 | tee -a yocto/build-cm4/repro-s8-t1.log
```
Expected in that case: `REPRODUCIBLE BUILD DELTA: ...`, exit 0, and the opt-in value visible in the log from the added echo line. Task 3 must then record status as "documented delta", not "reproducible".

### Task 3: Publish public-safe evidence and open the PR

**Files:**
- Create: `docs/compliance/evidence/prod/README.md`
- Create: `docs/compliance/GAP_REGISTER.md`
- Modify: `README.md` (Status section)
- Commit: no script repair here — any Task 1 repair is committed inside Task 1 to keep the staging worktree clean

**Interfaces:**
- Consumes: HEAD sha from Task 1, `BUILD-METADATA` values from Task 1, epoch from Task 2 step 1, `HASH1`/`HASH2` and outcome from Task 2 step 4.
- Produces: a public evidence page, a one-row public GAP register, a README status link, a green `ci-local.sh --sec` run, and a DCO-signed feature-branch commit plus PR.

- [ ] **Step 1: Write `docs/compliance/evidence/prod/README.md`**

Content requirements (plain Markdown, no private evidence copied):
- Title `Axiom OS — reproducible build evidence (GAP-SUPPLY-01)`.
- A first-line disclaimer: "Host build evidence only. This is not CM4 metal boot, TPM hardware, or production-device evidence."
- A table with exactly these fields and the values captured earlier: repository (`axiom-os-public`), commit sha, branch, `MACHINE=raspberrypi4-64`, image `axiom-image-prod`, `SOURCE_DATE_EPOCH=1796822400`, `AXIOM_REPRO_ALLOW_DELTA` value used, build 1 sha256, build 2 sha256, outcome (`PASS` or `documented delta`), run date.
- A `Staged binaries` section listing all five `BUILD-METADATA` lines from Task 1 step 8.
- A `Recipe review` section stating whether `axiom-image-prod.bb` and `verity-fit.inc` needed a change (expected: no change; FIT signing owner-provisioned with `FIT_GENERATE_KEYS=0`).
- A `Limits` section: no device flash, no hardware TPM, no funded ledger run; re-run after the next prod image or binary change.
- Do not include any external-tree artifact hash or external document paths.

- [ ] **Step 2: Write the public GAP subset**

Create `docs/compliance/GAP_REGISTER.md` with:
- A heading `Public GAP register (subset)` and one sentence: "This public tree tracks only GAP-SUPPLY-01 here; the full compliance register is not published."
- One table row for `GAP-SUPPLY-01` with columns `GAP | Scope | Public status | Evidence | Next`. Status is `host-verified reproducible` on PASS or `host delta documented` on acknowledged delta. Evidence links to `evidence/prod/README.md` (relative from this file: `evidence/prod/README.md`). Next: `re-run scripts/reproducible-build.sh after the next prod image or staged-binary change; hardware evidence remains open`.

- [ ] **Step 3: Add one README status line**

In `README.md`, under `## Status`, add one bullet:
```markdown
- **Reproducible production image build:** two `cleansstate` builds of `axiom-image-prod` under `SOURCE_DATE_EPOCH=1796822400` produced <same sha256 / a documented delta>. See [public evidence](docs/compliance/evidence/prod/README.md). This is host build evidence, not device evidence.
```
Replace `<same sha256 / a documented delta>` with the exact outcome and hash(es) from Task 2. Do not change any other status claim.

- [ ] **Step 4: Run the local CI gate**

Run:
```bash
./scripts/ci-local.sh --sec
```
Expected: exit 0, ending with `ci-local PASS (matches CI rust job)`. `cargo-deny` is installed on this host; do not re-run with `--skip-deny`. If the gate fails on a shell regression touched by this work, fix that change in this branch and re-run; do not weaken the gate.

- [ ] **Step 5: Commit on the feature branch**

Run:
```bash
git add docs/compliance/evidence/prod/README.md docs/compliance/GAP_REGISTER.md README.md
git commit -s -m "docs(s8): publish reproducible prod-image build evidence (S8-T1)"
git status --short
```
Expected: one DCO-signed commit; empty status output. Do not commit FIT keys, `yocto/build-cm4/**`, staged bins, or the log.

- [ ] **Step 6: Push the branch and open the PR without merging**

Run:
```bash
git push -u origin docs/s8-t1-reproducible-build
```
Then open a PR into `main` using `.github/pull_request_template.md`, filling the Security impact section with "Build/supply-chain evidence only; no trust-check or key-handling change." Expected: CI checks `shell`, `msrv-185`, `rust`, `perf-host`, `dco` are triggered. Stop before merging; merging requires explicit confirmation.
