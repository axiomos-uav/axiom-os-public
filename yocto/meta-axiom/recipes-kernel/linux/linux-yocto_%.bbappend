# P1 slice 1: dm-verity only (no lockdown/selinux — MODULE_SIG_FORCE bricks unsigned QEMU)
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
require conf/verity-fit.inc

SRC_URI:append = " file://dm-verity.cfg "
KERNEL_IMAGETYPES:append:qemuarm64 = " fitImage"
KERNEL_CLASSES:append:qemuarm64 = " kernel-fitimage"
