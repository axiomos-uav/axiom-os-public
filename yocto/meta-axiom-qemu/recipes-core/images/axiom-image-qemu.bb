DESCRIPTION = "Axiom OS QEMU aarch64 demo image (dm-verity + A/B WIC)"
LICENSE = "MIT"

inherit core-image
inherit axiom-verity
require conf/verity-fit.inc

IMAGE_INSTALL += " \
    packagegroup-core-boot \
    axiom-trust-services \
    axiom-verity-mount \
    axiom-uav-config \
    "

IMAGE_FEATURES += "ssh-server-openssh debug-tweaks"

# squashfs → verity slot → WIC A/B; tar.bz2 kept for inspect
IMAGE_FSTYPES = "squashfs wic tar.bz2"
WKS_FILE = "axiom-base.wks"
WKS_FILE_DEPENDS += "e2fsprogs-native dosfstools-native mtools-native"

# runqemu: WIC disk; U-Boot as firmware; FIT on boot partition supplies cmdline
QB_DEFAULT_FSTYPE = "wic"
QB_FSINFO = "wic:no-kernel-in-fs"
QB_DEFAULT_KERNEL = "none"
QB_DEFAULT_BIOS = "u-boot.bin"
QB_KERNEL_CMDLINE = "none"
IMAGE_BOOT_FILES = "u-boot.bin fitImage"
# WIC copies deploy u-boot.bin; without this, DISTRO/sstate churn can leave deploy empty.
EXTRA_IMAGEDEPENDS += "virtual/bootloader"
do_image_wic[depends] += "virtual/bootloader:do_deploy"
