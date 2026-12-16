# P1 FIT: enable when AXIOM_P1_FIT=1 (see conf/machine/axiom-cm4-p1.inc).
# KERNEL_IMAGETYPE=fitImage is set by that include — do not also append fitImage
# to KERNEL_IMAGETYPES (duplicates kernel-image-fitimage in PACKAGES).
FILESEXTRAPATHS:prepend := "${THISDIR}/files:"

SRC_URI:append = " file://dm-verity.cfg "
KERNEL_CLASSES:append = "${@bb.utils.contains('AXIOM_P1_FIT', '1', ' kernel-fitimage', '', d)}"
