# Inject U-Boot FIT config-signing pubkey into RPi firmware DTBs (OF_BOARD control FDT).
# Runs after FIT verity bootargs rebuild, before WIC packs the boot VFAT.

do_image_rpi_fitkeys[depends] += "u-boot-tools-native:do_populate_sysroot virtual/kernel:do_deploy u-boot:do_deploy"
do_image_rpi_fitkeys[dirs] = "${WORKDIR}/rpi-fitkeys ${DEPLOY_DIR_IMAGE}"

do_image_rpi_fitkeys() {
    if [ "${AXIOM_P1_FIT}" != "1" ]; then
        bbnote "axiom-rpi-fitkeys: AXIOM_P1_FIT!=1, skip"
        return
    fi
    if [ "${UBOOT_SIGN_ENABLE}" != "1" ]; then
        bbfatal "axiom-rpi-fitkeys: UBOOT_SIGN_ENABLE!=1"
    fi

    KEY_BASE="${UBOOT_SIGN_KEYDIR}/${UBOOT_SIGN_KEYNAME}"
    if [ ! -f "${KEY_BASE}.key" ] || [ ! -f "${KEY_BASE}.crt" ]; then
        bbfatal "axiom-rpi-fitkeys: missing ${KEY_BASE}.{key,crt}"
    fi

    MKIMAGE="${STAGING_BINDIR_NATIVE}/mkimage"
    if [ ! -x "${MKIMAGE}" ]; then
        MKIMAGE="mkimage"
    fi

    WORK="${WORKDIR}/rpi-fitkeys"
    rm -rf "${WORK}"
    mkdir -p "${WORK}"

    # Flattened DTB names as deployed by linux-raspberrypi / IMAGE_BOOT_FILES
    found=0
    for dtb in \
        bcm2711-rpi-4-b.dtb \
        bcm2711-rpi-400.dtb \
        bcm2711-rpi-cm4.dtb \
        bcm2711-rpi-cm4s.dtb; do
        SRC="${DEPLOY_DIR_IMAGE}/${dtb}"
        if [ ! -e "${SRC}" ]; then
            continue
        fi
        found=1
        cp -L "${SRC}" "${WORK}/${dtb}"
        # Dummy auto-conf FIT adds /signature pubkey material into -K DTB (same as uboot-sign).
        "${MKIMAGE}" -f auto-conf \
            -k "${UBOOT_SIGN_KEYDIR}" \
            -o sha256,rsa2048 \
            -g "${UBOOT_SIGN_KEYNAME}" \
            -K "${WORK}/${dtb}" \
            -d /dev/null \
            -r "${WORK}/unused-${dtb}.itb"
        install -m 0644 "${WORK}/${dtb}" "${SRC}"
        bbnote "axiom-rpi-fitkeys: injected FIT pubkey into ${dtb}"
    done

    if [ "${found}" -eq 0 ]; then
        bbfatal "axiom-rpi-fitkeys: no bcm2711-*.dtb under ${DEPLOY_DIR_IMAGE}"
    fi
}

addtask do_image_rpi_fitkeys after do_image_fit_verityargs before do_image_wic
do_image_wic[depends] += "${PN}:do_image_rpi_fitkeys"
