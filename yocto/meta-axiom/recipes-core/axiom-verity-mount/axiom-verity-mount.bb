SUMMARY = "/data mount + tmpfiles for Axiom verity images"
DESCRIPTION = "systemd mount for LABEL=data at /data; Trust Services dirs via tmpfiles"
LICENSE = "MIT"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302"

SRC_URI = " \
    file://data.mount \
    file://axiom-data.conf \
"

S = "${WORKDIR}"

inherit systemd

SYSTEMD_SERVICE:${PN} = "data.mount"
SYSTEMD_AUTO_ENABLE = "enable"

do_install() {
    install -d ${D}${systemd_system_unitdir}
    install -m 0644 ${WORKDIR}/data.mount ${D}${systemd_system_unitdir}/data.mount
    install -d ${D}${sysconfdir}/systemd/system
    ln -sf /dev/null ${D}${sysconfdir}/systemd/system/systemd-remount-fs.service
    install -d ${D}${libdir}/tmpfiles.d
    install -m 0644 ${WORKDIR}/axiom-data.conf ${D}${libdir}/tmpfiles.d/axiom-data.conf
    install -d ${D}/data
}

FILES:${PN} = "${systemd_system_unitdir}/data.mount ${sysconfdir}/systemd/system/systemd-remount-fs.service ${libdir}/tmpfiles.d/axiom-data.conf /data"
