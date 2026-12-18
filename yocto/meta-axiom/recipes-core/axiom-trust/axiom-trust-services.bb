SUMMARY = "Axiom OS Trust Services (axkey axld axsign axota axctl axverify)"
DESCRIPTION = "Installs Rust Trust Services binaries and systemd units"
LICENSE = "Apache-2.0"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/Apache-2.0;md5=89aea4e17d99a7cacdbeed46a0096b10"

# Stage aarch64 bins first: scripts/stage-trust-services.sh
SRC_URI = " \
    file://bins/axkey \
    file://bins/axld \
    file://bins/axsign \
    file://bins/axota \
    file://bins/axctl \
    file://bins/axverify \
    file://bins/axiom-demo \
    file://bins/BUILD-METADATA \
    file://axkey.service \
    file://axld.service \
    file://axsign.service \
    file://axota.service \
    file://axld.toml \
"

S = "${WORKDIR}"

inherit systemd useradd

USERADD_PACKAGES = "${PN}"

# AXIOM-SEC-012: dedicated daemon users + shared group. Fixed ids so the
# prod drop-ins' axkey peer-UID ACL (--anchor-sign-uids 382 etc.) and
# 0660 group-accessible sockets stay coherent. Metal behaviour of the
# hardening directives is not verified (GAP-PROC-02).
GROUPADD_PARAM:${PN} = "--system --gid 380 axiom"
USERADD_PARAM:${PN} = "--system --uid 381 --gid axiom --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin axkey; \
    --system --uid 382 --gid axiom --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin axld; \
    --system --uid 383 --gid axiom --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin axsign; \
    --system --uid 384 --gid axiom --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin axota"

SYSTEMD_SERVICE:${PN} = "axkey.service axld.service axsign.service axota.service"
SYSTEMD_AUTO_ENABLE = "enable"

do_install() {
    install -d ${D}${bindir}
    install -d ${D}${systemd_system_unitdir}
    install -d ${D}${sysconfdir}/axld
    install -d ${D}${datadir}/axiom
    # /data is the verity image mount (axiom-verity-mount); do not bake it here

    for b in axkey axld axsign axota axctl axverify axiom-demo; do
        if [ ! -f ${WORKDIR}/bins/$b ]; then
            bbfatal "missing staged binary bins/$b — run scripts/stage-trust-services.sh"
        fi
        install -m 0755 ${WORKDIR}/bins/$b ${D}${bindir}/$b
    done

    install -m 0644 ${WORKDIR}/axkey.service ${D}${systemd_system_unitdir}/
    install -m 0644 ${WORKDIR}/axld.service ${D}${systemd_system_unitdir}/
    install -m 0644 ${WORKDIR}/axsign.service ${D}${systemd_system_unitdir}/
    install -m 0644 ${WORKDIR}/axota.service ${D}${systemd_system_unitdir}/
    install -m 0644 ${WORKDIR}/axld.toml ${D}${sysconfdir}/axld/axld.toml
    install -m 0644 ${WORKDIR}/bins/BUILD-METADATA ${D}${datadir}/axiom/trust-build-metadata
}

FILES:${PN} += "${datadir}/axiom/trust-build-metadata"

FILES:${PN} += "${bindir}/* ${systemd_system_unitdir}/* ${sysconfdir}/axld/*"
RDEPENDS:${PN} += "libtss2 libtss2-mu libtss2-tcti-device"
