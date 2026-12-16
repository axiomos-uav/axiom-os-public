#!/usr/bin/env bash
# Install Scarthgap + QEMU host packages (needs sudo).
set -euo pipefail
sudo apt-get update
sudo apt-get install -y \
  gawk wget git diffstat unzip texinfo gcc build-essential chrpath socat \
  cpio python3 python3-pip python3-pexpect xz-utils debianutils iputils-ping \
  python3-git python3-jinja2 python3-subunit zstd liblz4-tool file locales \
  libacl1 qemu-system-arm gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
  cryptsetup-bin
echo "Host deps installed. Prefer distro tools over ~/.local/axiom-host when both exist."
