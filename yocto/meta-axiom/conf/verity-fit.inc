# Verified boot / FIT notes
# P1 slice 1: dm-verity enforce on QEMU (see axiom-verity.bbclass)
# P1 slice 2: Sign FIT with manufacturer key (U-Boot CONFIG_FIT_SIGNATURE)
#   1. Sign FIT (U-Boot CONFIG_FIT_SIGNATURE)
#   2. Pass root hash into FIT / bootargs
#   3. Fail-closed: any verify failure → halt (reflash only)
#
# Kernel fragments: linux-yocto_%.bbappend applies dm-verity.cfg only (slice 1).

AXIOM_VERITY_MODE = "enforce"
# Slice 2 uses Poky RSA FIT signing artifacts. Task 3 still switches QEMU to boot via U-Boot.
AXIOM_FIT_SIGN = "rsa2048"
AXIOM_FIT_KERNEL_LOADADDR ??= "0x40400000"
UBOOT_SIGN_ENABLE = "1"
FIT_GENERATE_KEYS = "1"
UBOOT_SIGN_KEYDIR = "${TOPDIR}/axiom-fit-keys"
UBOOT_SIGN_IMG_KEYNAME = "axiom-fit-img"
UBOOT_SIGN_KEYNAME = "axiom-fit"
