#!/usr/bin/env bash
# Generate self-signed lab PK, KEK, db keys and enroll them offline into OVMF_VARS.enrolled.fd.
# Private keys live strictly under work/keys/ (gitignored, chmod 600).
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="${REPO_DIR}/work"
KEY_DIR="${WORK_DIR}/keys"
FW_DIR="${WORK_DIR}/firmware"
EMPTY_VARS="${FW_DIR}/OVMF_VARS.empty.fd"
ENROLLED_VARS="${FW_DIR}/OVMF_VARS.enrolled.fd"

OWNER_GUID="46574c41-4230-4f57-4e45-523030303031"

if [[ ! -f "${EMPTY_VARS}" ]]; then
  echo "[fwlab] ERROR: ${EMPTY_VARS} missing; run firmware/build_ovmf.sh first." >&2
  exit 1
fi

mkdir -p "${KEY_DIR}"
chmod 700 "${KEY_DIR}"

gen_cert() {
  local name="$1"
  local cn="$2"
  if [[ ! -f "${KEY_DIR}/${name}.key" || ! -f "${KEY_DIR}/${name}.crt" ]]; then
    echo "[fwlab] Generating lab ${name} key/cert (${cn})..."
    openssl req -new -x509 -newkey rsa:2048 \
      -keyout "${KEY_DIR}/${name}.key" \
      -out "${KEY_DIR}/${name}.crt" \
      -days 3650 \
      -nodes \
      -sha256 \
      -subj "/CN=${cn}/" >/dev/null 2>&1
    chmod 600 "${KEY_DIR}/${name}.key"
    chmod 644 "${KEY_DIR}/${name}.crt"
  fi
}

gen_cert "PK"             "FWLab Platform Key"
gen_cert "KEK"            "FWLab Key Exchange Key"
gen_cert "db"             "FWLab Signature Database Key"
gen_cert "rogue_db"       "Third-Party EFI Signing CA 2026"
gen_cert "legacy_db_2011" "FWLab Legacy UEFI CA 2011"

echo "[fwlab] Enrolling PK/KEK/db and enabling Secure Boot into OVMF_VARS.enrolled.fd..."
virt-fw-vars \
  -i "${EMPTY_VARS}" \
  --set-pk "${OWNER_GUID}" "${KEY_DIR}/PK.crt" \
  --add-kek "${OWNER_GUID}" "${KEY_DIR}/KEK.crt" \
  --add-db "${OWNER_GUID}" "${KEY_DIR}/db.crt" \
  --sb \
  -o "${ENROLLED_VARS}"

echo "[fwlab] Offline verification of enrolled varstore:"
virt-fw-vars -i "${ENROLLED_VARS}" -p | head -n 45
sha256sum "${ENROLLED_VARS}"
