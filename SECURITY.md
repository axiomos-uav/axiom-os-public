# Security policy

## Supported versions

| Tree | Support |
|---|---|
| This public `main` branch, lab images, software keys | Best effort. Not a production deployment. |
| Production claims (hardware TPM, software keys banned, verified boot on a flashed device) | Not yet. Image recipes and host tests exist. Device evidence does not. |

Software-key builds are for development and QEMU. The production image recipe rejects them.

## Reporting a vulnerability

Please do not open a public GitHub issue, discussion, or pull request for a flaw that could bypass boot integrity, command authentication, the audit log, or signed updates.

Use GitHub private vulnerability reporting:

<https://github.com/axiomos-uav/axiom-os-public/security/advisories/new>

The same process is linked from the security policy page, which shows this file: <https://github.com/axiomos-uav/axiom-os-public/security/policy>.

If you cannot use that form, email **engineering@axiom-os.io** with:

- The component (`axkey`, `axsign`, `axld`, `axota`, `axverify`, `axconsole`, a Yocto image, or a script)
- The commit or image stamp, if you know it
- What you observed, at a high level
- Who is affected

We aim to acknowledge the report within 7 days and to coordinate disclosure after a fix or a practical mitigation exists.

## In scope

- Fail-open paths in boot verification, command signing, audit verification, or OTA checks
- Signature bypasses, nonce-window mistakes, and allowlist bypasses
- Key-store permissions and accidental export of private key material
- Production-image settings that weaken the checks above

The scripts under `scripts/sec-*.sh` and `scripts/axsec-*.sh` are regression tests. Improvements are welcome through a pull request once maintainers have agreed the disclosure can be public.

## Out of scope

- A missing hardware result that this repository already describes as open (CM4 flash, hardware TPM, a funded ledger submission)
- Issues that require a leaked production key or physical possession of a device we have not shipped

## Secrets

Do not commit `.env` files, PEMs, software key stores, manufacturer signing keys, or OTA allowlists that contain real hashes. `.gitignore` already ignores those patterns. If you find one in the history of this public repository, email the address above so it can be rotated and removed.
