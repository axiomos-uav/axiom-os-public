DESCRIPTION = "Axiom OS CM4 / RPi4-64 P1 image (signed FIT + dm-verity; lab softkey OK)"
LICENSE = "MIT"

# Requires local.conf: require conf/machine/axiom-cm4-p1.inc
# (scripts/bitbake-cm4-p1-image.sh installs that block).

inherit core-image
inherit axiom-verity
inherit axiom-rpi-fitkeys
require conf/verity-fit.inc

IMAGE_INSTALL += " \
    packagegroup-core-boot \
    axiom-trust-services \
    axiom-verity-mount \
    axiom-uav-config \
    "

IMAGE_FEATURES += "ssh-server-openssh debug-tweaks"

IMAGE_FSTYPES = "squashfs wic tar.bz2"
WKS_FILE = "axiom-rpi.wks"
WKS_FILE_DEPENDS += "e2fsprogs-native dosfstools-native mtools-native"

# Prefer bootimg-partition picking up RPi IMAGE_BOOT_FILES (firmware + u-boot + fitImage)
IMAGE_BOOT_FILES:append = " fitImage"
