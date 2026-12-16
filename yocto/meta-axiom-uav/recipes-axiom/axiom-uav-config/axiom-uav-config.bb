SUMMARY = "Axiom UAV vertical profile configuration"
LICENSE = "Apache-2.0"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/Apache-2.0;md5=89aea4e17d99a7cacdbeed46a0096b10"

SRC_URI = "file://axiom-uav.env file://u-space-events.json \
           file://axiom-status file://axiom-status.sh"

S = "${WORKDIR}"

do_install() {
    install -d ${D}${sysconfdir}/axiom
    install -m 0644 ${WORKDIR}/axiom-uav.env ${D}${sysconfdir}/axiom/axiom-uav.env
    install -m 0644 ${WORKDIR}/u-space-events.json ${D}${sysconfdir}/axiom/u-space-events.json
    install -d ${D}${bindir}
    install -m 0755 ${WORKDIR}/axiom-status ${D}${bindir}/axiom-status
    install -d ${D}${sysconfdir}/profile.d
    install -m 0644 ${WORKDIR}/axiom-status.sh ${D}${sysconfdir}/profile.d/axiom-status.sh
}

FILES:${PN} = "${sysconfdir}/axiom/* ${bindir}/axiom-status ${sysconfdir}/profile.d/axiom-status.sh"
