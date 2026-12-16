# P1 FIT + dm-verity boot for raspberrypi4-64 (include from local.conf for cm4-p1 builds).
# Lab Gate B image (axiom-image-cm4 / rpi-sdimg) must NOT include this file.

AXIOM_P1_FIT = "1"
RPI_USE_U_BOOT = "1"
ENABLE_UART = "1"

# Stock rpi arm64 uses booti+Image; P1 boots signed FIT via bootm (boot.scr).
KERNEL_IMAGETYPE = "fitImage"
KERNEL_BOOTCMD = "bootm"

# MMC rootfsA slot (GPT p2) — see axiom-rpi.wks
AXIOM_VERITY_DATA_DEV = "/dev/mmcblk0p2"
AXIOM_VERITY_HASH_DEV = "/dev/mmcblk0p2"
AXIOM_VERITY_CONSOLE = "console=ttyS0,115200"

# RPi arm64 kernel load (U-Boot kernel_addr_r)
AXIOM_FIT_KERNEL_LOADADDR = "0x00080000"
# Stock linux-raspberrypi ITS embeds every overlay; rebuild kernel+bootargs only.
AXIOM_FIT_MINIMAL = "1"

require conf/verity-fit.inc
