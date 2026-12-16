# Axiom OS base image (Scarthgap). Full bitbake requires poky + BSP.
DESCRIPTION = "Axiom OS core image with Trust Services (dm-verity + A/B WIC)"
LICENSE = "MIT"

inherit core-image
inherit axiom-verity
require conf/verity-fit.inc

IMAGE_INSTALL += " \
    packagegroup-core-boot \
    axiom-trust-services \
    axiom-verity-mount \
    "

IMAGE_FEATURES += "ssh-server-openssh"

IMAGE_FSTYPES = "squashfs wic tar.bz2"
WKS_FILE = "axiom-base.wks"
WKS_FILE_DEPENDS += "e2fsprogs-native dosfstools-native mtools-native"
IMAGE_BOOT_FILES ?= "Image"
