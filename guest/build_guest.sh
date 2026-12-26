#!/usr/bin/env bash
# Build minimal zero-network guest initramfs (busybox), sign kernel & FwLabBoot.efi
# with lab db key, and pack a 64 MiB FAT32 ESP image using mtools (ZERO sudo, ZERO loop mounts).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="${REPO_DIR}/work"
KEY_DIR="${WORK_DIR}/keys"
FW_DIR="${WORK_DIR}/firmware"
GUEST_DIR="${WORK_DIR}/guest"
INITRD_ROOT="${WORK_DIR}/build/initramfs-root"
if [[ -n "${FWLAB_KERNEL:-}" ]]; then
  HOST_KERNEL="${FWLAB_KERNEL}"
else
  HOST_KERNEL="$(find /boot -maxdepth 1 -type f -name 'vmlinuz-*' ! -name '*rescue*' -readable 2>/dev/null | sort -V | tail -n 1 || true)"
fi
if [[ -z "${HOST_KERNEL}" || ! -r "${HOST_KERNEL}" ]]; then
  echo "[fwlab] ERROR: no readable guest kernel found in /boot/vmlinuz-* (excluding *rescue*)." >&2
  echo "        Set FWLAB_KERNEL=/path/to/vmlinuz and re-run (see README.md)." >&2
  exit 1
fi
echo "[fwlab] Using guest kernel: ${HOST_KERNEL}"

for req in "${KEY_DIR}/db.key" "${KEY_DIR}/db.crt" "${FW_DIR}/FwLabBoot.unsigned.efi" "${FW_DIR}/FwLabBootAlt.unsigned.efi" "${HOST_KERNEL}"; do
  if [[ ! -f "${req}" ]]; then
    echo "[fwlab] ERROR: missing prerequisite ${req}" >&2
    exit 1
  fi
done

mkdir -p "${GUEST_DIR}"
rm -rf "${INITRD_ROOT}"
mkdir -p "${INITRD_ROOT}"/{bin,sbin,proc,sys,dev,etc,tmp}

# 1. Populate static busybox & applet symlinks
BUSYBOX_BIN="$(command -v busybox)"
cp -f "${BUSYBOX_BIN}" "${INITRD_ROOT}/bin/busybox"
chmod 755 "${INITRD_ROOT}/bin/busybox"
for app in sh mount umount ls cat echo grep awk tr od base64 sha256sum wc seq basename sleep sync poweroff dmesg uname mkdir stty head cut; do
  ln -sf /bin/busybox "${INITRD_ROOT}/bin/${app}"
done
ln -sf /bin/busybox "${INITRD_ROOT}/sbin/poweroff"

# 1b. Bundle tpm2_quote + TSS2 device TCTI & shared libs so guest signs a real TPM2 quote
TPM2_BIN="$(command -v tpm2)"
cp -fL "${TPM2_BIN}" "${INITRD_ROOT}/bin/tpm2"
chmod 755 "${INITRD_ROOT}/bin/tpm2"
ln -sf /bin/tpm2 "${INITRD_ROOT}/bin/tpm2_quote"
mkdir -p "${INITRD_ROOT}/lib64" "${INITRD_ROOT}/usr/lib64"

copy_lib_tree() {
  local target="$1"
  local lib
  while IFS= read -r lib; do
    [[ -n "${lib}" && -f "${lib}" ]] || continue
    local dir
    dir="$(dirname "${lib}")"
    mkdir -p "${INITRD_ROOT}${dir}"
    cp -fL "${lib}" "${INITRD_ROOT}${lib}"
  done < <(ldd "${target}" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u)
}
copy_lib_tree "${TPM2_BIN}"
if [[ -e /lib64/libtss2-tcti-device.so.0 ]]; then
  cp -fL /lib64/libtss2-tcti-device.so.0 "${INITRD_ROOT}/lib64/libtss2-tcti-device.so.0"
  copy_lib_tree /lib64/libtss2-tcti-device.so.0
fi

cp -f "${REPO_DIR}/guest/init" "${INITRD_ROOT}/init"
chmod 755 "${INITRD_ROOT}/init"

# Pack gzip-compressed newc cpio initramfs
(
  cd "${INITRD_ROOT}"
  find . | LC_ALL=C sort | cpio --quiet -o -H newc | gzip -9 > "${GUEST_DIR}/initramfs.img"
)
echo "[fwlab] initramfs built: ${GUEST_DIR}/initramfs.img ($(stat -c '%s' "${GUEST_DIR}/initramfs.img") bytes)"

# 2. Sign guest kernel (strip distro sig first) & FwLabBoot.efi strictly with our lab db key
cp -f "${HOST_KERNEL}" "${GUEST_DIR}/vmlinuz.raw"
sbattach --remove "${GUEST_DIR}/vmlinuz.raw" 2>/dev/null || true
sbsign --key "${KEY_DIR}/db.key" --cert "${KEY_DIR}/db.crt" \
  --output "${GUEST_DIR}/vmlinuz.signed.efi" "${GUEST_DIR}/vmlinuz.raw"
sbverify --cert "${KEY_DIR}/db.crt" "${GUEST_DIR}/vmlinuz.signed.efi"

sbsign --key "${KEY_DIR}/db.key" --cert "${KEY_DIR}/db.crt" \
  --output "${GUEST_DIR}/BOOTX64.EFI" "${FW_DIR}/FwLabBoot.unsigned.efi"
sbverify --cert "${KEY_DIR}/db.crt" "${GUEST_DIR}/BOOTX64.EFI"

SCEN_DIR="${WORK_DIR}/scenarios"
mkdir -p "${SCEN_DIR}"

sbsign --key "${KEY_DIR}/db.key" --cert "${KEY_DIR}/db.crt" \
  --output "${GUEST_DIR}/BOOTX64.ALT.EFI" "${FW_DIR}/FwLabBootAlt.unsigned.efi"
sbverify --cert "${KEY_DIR}/db.crt" "${GUEST_DIR}/BOOTX64.ALT.EFI"

# 3. Build 64 MiB FAT32 ESP image without sudo or loop mounts
ESP_IMG="${GUEST_DIR}/esp.img"
rm -f "${ESP_IMG}"
truncate -s 64M "${ESP_IMG}"
mkfs.vfat -F 32 -n FWLABESP "${ESP_IMG}" >/dev/null
mmd -i "${ESP_IMG}" ::/EFI ::/EFI/BOOT ::/EFI/FWLAB
mcopy -i "${ESP_IMG}" "${GUEST_DIR}/BOOTX64.EFI"       ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "${ESP_IMG}" "${GUEST_DIR}/vmlinuz.signed.efi" ::/EFI/FWLAB/VMLINUZ.EFI
mcopy -i "${ESP_IMG}" "${GUEST_DIR}/initramfs.img"      ::/EFI/FWLAB/INITRAMFS.IMG

# 4. S3 tampered ESP (unsigned BOOTX64.EFI — expected to be blocked by OVMF Secure Boot)
ESP_S3="${SCEN_DIR}/esp.s3.img"
cp -f "${ESP_IMG}" "${ESP_S3}"
mcopy -o -i "${ESP_S3}" "${FW_DIR}/FwLabBoot.unsigned.efi" ::/EFI/BOOT/BOOTX64.EFI

# 5. S3b tampered ESP (signed alternate loader — boots under Secure Boot, drifts PCR[4])
ESP_S3B="${SCEN_DIR}/esp.s3b.img"
cp -f "${ESP_IMG}" "${ESP_S3B}"
mcopy -o -i "${ESP_S3B}" "${GUEST_DIR}/BOOTX64.ALT.EFI" ::/EFI/BOOT/BOOTX64.EFI

# 6. S5 / S5b legacy-signed ESP (signed with FWLab Legacy UEFI CA 2011)
if [[ -f "${KEY_DIR}/legacy_db_2011.key" && -f "${KEY_DIR}/legacy_db_2011.crt" ]]; then
  sbsign --key "${KEY_DIR}/legacy_db_2011.key" --cert "${KEY_DIR}/legacy_db_2011.crt" \
    --output "${GUEST_DIR}/BOOTX64.LEGACY2011.EFI" "${FW_DIR}/FwLabBootAlt.unsigned.efi"
  sbverify --cert "${KEY_DIR}/legacy_db_2011.crt" "${GUEST_DIR}/BOOTX64.LEGACY2011.EFI"
  ESP_S5="${SCEN_DIR}/esp.s5.img"
  cp -f "${ESP_IMG}" "${ESP_S5}"
  mcopy -o -i "${ESP_S5}" "${GUEST_DIR}/BOOTX64.LEGACY2011.EFI" ::/EFI/BOOT/BOOTX64.EFI
  sha256sum "${ESP_S5}"
fi

echo "[fwlab] ESP image contents (baseline):"
mdir -i "${ESP_IMG}" -/ ::/
sha256sum "${ESP_IMG}" "${ESP_S3}" "${ESP_S3B}"
