#!/bin/sh
# Regression test for the axiom-status verity line.
#
# The kernel cmdline carries the dm-verity root hash positionally inside
#   dm-mod.create="axiomroot,,,ro,0 <sect> verity 1 ... sha256 <hash> <salt>"
# There is no literal "hash=" token, so the old grep-based extraction silently
# dropped the verity line. This test pins the expected output.
#
# The script reads /proc/cmdline directly (no test seam in production); the
# test substitutes the path in a scratch copy.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
SRC="$ROOT/yocto/meta-axiom-uav/recipes-axiom/axiom-uav-config/files/axiom-status"
HASH=68083f0f0d2c3746a270ccac07f389927c954ce4db84e39e923fa009fcd933d1
SALT=20807a106c2faebc8c2711fc7b089c384cceb47ad81b0484342350b525acf5c4

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
mkdir -p "$TMP/bin"

# Minimal stubs so the posture screen is deterministic on a dev host.
cat > "$TMP/bin/systemctl" <<'STUB'
#!/bin/sh
echo active
STUB
cat > "$TMP/bin/df" <<'STUB'
#!/bin/sh
printf 'Filesystem Size Used Avail Use%% Mounted on\n/dev/root 1G 1M 1G 1%% /data\n'
STUB
cat > "$TMP/bin/uname" <<'STUB'
#!/bin/sh
echo test-kernel
STUB
chmod +x "$TMP/bin/"*

run_status() { # $1 = cmdline fixture path
    sed "s|/proc/cmdline|$1|" "$SRC" > "$TMP/axiom-status"
    PATH="$TMP/bin:$PATH" sh "$TMP/axiom-status"
}

cat > "$TMP/cmdline" <<EOF
console=ttyAMA0 dm-mod.create="axiomroot,,,ro,0 1048576 verity 1 /dev/mmcblk0p2 /dev/mmcblk0p2 4096 4096 131072 131072 sha256 $HASH $SALT" root=/dev/dm-0 rootfstype=squashfs ro dm-verity.panic_on_corruption=1
EOF

out=$(run_status "$TMP/cmdline")

short=$(printf '%s' "$HASH" | cut -c1-16)
if ! printf '%s\n' "$out" | grep -q "verity  ${short}\.\."; then
    printf 'FAIL: verity line missing/incorrect. Output:\n%s\n' "$out" >&2
    exit 1
fi

# Trust cells render as "[ OK ] <service>" (space between cell and name).
if ! printf '%s\n' "$out" | grep -q '\[ OK \] axkey'; then
    printf 'FAIL: trust cell spacing incorrect. Output:\n%s\n' "$out" >&2
    exit 1
fi

# No dm-verity table -> no verity line (fail-soft, no false positive).
printf 'console=ttyAMA0 root=/dev/mmcblk0p2 ro\n' > "$TMP/cmdline-noverity"
out2=$(run_status "$TMP/cmdline-noverity")
if printf '%s\n' "$out2" | grep -q '^  verity  '; then
    printf 'FAIL: verity line printed without a dm-verity cmdline. Output:\n%s\n' "$out2" >&2
    exit 1
fi

echo "PASS: axiom-status verity extraction"
