DESCRIPTION = "Axiom OS CM4 / RPi4-64 lab image (Gate B — softkey OK)"
LICENSE = "MIT"

# Lab metal first: standard RPi SD image. P1 FIT+verity on CM4 is a follow-on
# (needs kernel-fitimage + U-Boot on this MACHINE; QEMU already proves that path).
inherit core-image

IMAGE_INSTALL += " \
    packagegroup-core-boot \
    axiom-trust-services \
    axiom-uav-config \
    "

IMAGE_FEATURES += "ssh-server-openssh debug-tweaks"

# Flashable SD image for CM4 / Pi4-64
IMAGE_FSTYPES = "ext3 tar.bz2 rpi-sdimg"

# Default BOOT_SPACE=49152 KiB fills after firmware+overlays; Image ~27MiB.
BOOT_SPACE = "131072"
