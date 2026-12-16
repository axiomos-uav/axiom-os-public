FILESEXTRAPATHS:prepend := "${THISDIR}/files:"
require conf/verity-fit.inc

SRC_URI:append:qemuarm64 = " file://axiom-fit-sig.cfg"
SRC_URI:append:raspberrypi4-64 = " file://axiom-fit-sig-rpi.cfg"

do_compile:append:qemuarm64() {
    ln -sf arch/${UBOOT_ARCH_DIR}/dts/qemu-arm64.dtb ${B}/u-boot.dtb
}

# uboot-sign needs ${B}/u-boot.dtb to inject RSA pubkey (rpi_arm64 DEFAULT_DEVICE_TREE).
do_compile:append:raspberrypi4-64() {
    ln -sf arch/${UBOOT_ARCH_DIR}/dts/bcm2711-rpi-4-b.dtb ${B}/u-boot.dtb
}
