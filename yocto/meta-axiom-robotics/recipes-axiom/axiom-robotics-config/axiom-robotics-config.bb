SUMMARY = "Axiom robotics vertical (ROS 2 DDS signing placeholder)"
LICENSE = "Apache-2.0"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/Apache-2.0;md5=89aea4e17d99a7cacdbeed46a0096b10"
SRC_URI = "file://axiom-robotics.env"
S = "${WORKDIR}"
do_install() {
    install -d ${D}${sysconfdir}/axiom
    install -m 0644 ${WORKDIR}/axiom-robotics.env ${D}${sysconfdir}/axiom/axiom-robotics.env
}
FILES:${PN} = "${sysconfdir}/axiom/*"
