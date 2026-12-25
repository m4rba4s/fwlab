#!/usr/bin/env bash
# Build pinned UEFITool/UEFIExtract (in-repo, no Qt, no sudo),
# clean OVMF S0, canary OVMF S1 (with FWLabPkg/CanaryDxe), and FwLabBoot.efi.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="${REPO_DIR}/work"
SRC_DIR="${WORK_DIR}/src"
BUILD_DIR="${WORK_DIR}/build"
FW_OUT="${WORK_DIR}/firmware"

EDK2_TAG="edk2-stable202611"
EDK2_COMMIT="556dcfb466e9f05affeaff881d738807f8156d3c"
UEFITOOL_TAG="A78"
UEFITOOL_COMMIT="d69caea4cae06ef8e468f24717af288a1111923a"

JOBS="$(nproc)"
mkdir -p "${SRC_DIR}" "${BUILD_DIR}" "${FW_OUT}"

# 1. Clone and build CLI UEFIExtract (in-repo)
UEFITOOL_DIR="${SRC_DIR}/uefitool"
UEFIEXTRACT_BIN="${BUILD_DIR}/uefiextract/uefiextract"
if [[ ! -d "${UEFITOOL_DIR}/.git" ]]; then
  echo "[fwlab] Cloning LongSoft/UEFITool @ ${UEFITOOL_TAG}..."
  git clone --depth 1 --branch "${UEFITOOL_TAG}" https://github.com/LongSoft/UEFITool.git "${UEFITOOL_DIR}"
fi
actual_ut="$(git -C "${UEFITOOL_DIR}" rev-parse HEAD)"
if [[ "${actual_ut}" != "${UEFITOOL_COMMIT}" ]]; then
  echo "[fwlab] ERROR: UEFITool commit mismatch: ${actual_ut} != ${UEFITOOL_COMMIT}" >&2
  exit 1
fi
if [[ ! -x "${UEFIEXTRACT_BIN}" ]]; then
  echo "[fwlab] Building UEFIExtract CLI..."
  cmake -S "${UEFITOOL_DIR}/UEFIExtract" -B "${BUILD_DIR}/uefiextract" -DCMAKE_BUILD_TYPE=Release
  cmake --build "${BUILD_DIR}/uefiextract" -j"${JOBS}"
fi
echo "[fwlab] UEFIExtract ready: ${UEFIEXTRACT_BIN}"

# 2. Clone pinned EDK II + submodules
EDK2_DIR="${SRC_DIR}/edk2"
if [[ ! -d "${EDK2_DIR}/.git" ]]; then
  echo "[fwlab] Cloning tianocore/edk2 @ ${EDK2_TAG}..."
  git clone --depth 1 --branch "${EDK2_TAG}" https://github.com/tianocore/edk2.git "${EDK2_DIR}"
fi
actual_edk2="$(git -C "${EDK2_DIR}" rev-parse HEAD)"
if [[ "${actual_edk2}" != "${EDK2_COMMIT}" ]]; then
  echo "[fwlab] ERROR: EDK II commit mismatch: ${actual_edk2} != ${EDK2_COMMIT}" >&2
  exit 1
fi
if [[ ! -f "${EDK2_DIR}/MdeModulePkg/Library/BrotliCustomDecompressLib/brotli/README.md" ]]; then
  echo "[fwlab] Initializing EDK II submodules (shallow)..."
  git -C "${EDK2_DIR}" submodule update --init --depth 1 --recursive
fi

# 3. Build EDK II BaseTools
if [[ ! -x "${EDK2_DIR}/BaseTools/Source/C/bin/GenFw" ]]; then
  echo "[fwlab] Building EDK II BaseTools..."
  make -C "${EDK2_DIR}/BaseTools" -j"${JOBS}"
fi

# Source EDK II environment (avoid nounset issues inside edksetup.sh)
export WORKSPACE="${WORK_DIR}/edk2-ws"
mkdir -p "${WORKSPACE}"
export PACKAGES_PATH="${EDK2_DIR}:${REPO_DIR}/firmware:${BUILD_DIR}"
export EDK_TOOLS_PATH="${EDK2_DIR}/BaseTools"
export PYTHON_COMMAND="$(command -v python3)"
set +u
source "${EDK2_DIR}/edksetup.sh" BaseTools
set -u

OVMF_FLAGS=(
  -n "${JOBS}"
  -a IA32 -a X64
  -b DEBUG
  -t GCC
  -D FD_SIZE_4MB
  -D SECURE_BOOT_ENABLE=TRUE
  -D SMM_REQUIRE=TRUE
  -D TPM2_ENABLE=TRUE
  -D TPM2_CONFIG_ENABLE=TRUE
  -D NETWORK_ENABLE=FALSE
  -D HTTP_BOOT_ENABLE=FALSE
)

# 4. Build clean S0 OVMF
if [[ ! -f "${FW_OUT}/OVMF_CODE.s0.fd" || ! -f "${FW_OUT}/OVMF_VARS.empty.fd" ]]; then
  echo "[fwlab] Building clean S0 OVMF (SECURE_BOOT + SMM_REQUIRE + TPM2)..."
  build -p OvmfPkg/OvmfPkgIa32X64.dsc "${OVMF_FLAGS[@]}"
  cp -f "${WORKSPACE}/Build/Ovmf3264/DEBUG_GCC/FV/OVMF_CODE.fd" "${FW_OUT}/OVMF_CODE.s0.fd"
  cp -f "${WORKSPACE}/Build/Ovmf3264/DEBUG_GCC/FV/OVMF_VARS.fd" "${FW_OUT}/OVMF_VARS.empty.fd"
fi
echo "[fwlab] S0 OVMF ready: ${FW_OUT}/OVMF_CODE.s0.fd"

# 5. Generate S1 DSC/FDF in work/build/ (leaves EDK II source tree clean)
python3 - "${EDK2_DIR}/OvmfPkg" "${BUILD_DIR}" <<'PY'
import sys
from pathlib import Path

ovmf_dir = Path(sys.argv[1])
build_dir = Path(sys.argv[2])

dsc_src = (ovmf_dir / "OvmfPkgIa32X64.dsc").read_text(encoding="utf-8")
fdf_src = (ovmf_dir / "OvmfPkgIa32X64.fdf").read_text(encoding="utf-8")

# Point S1 DSC at generated S1 FDF and isolated output dir
dsc_out = dsc_src.replace(
    "FLASH_DEFINITION               = OvmfPkg/OvmfPkgIa32X64.fdf",
    "FLASH_DEFINITION               = OvmfIa32X64S1.fdf",
    1,
)
dsc_out = dsc_out.replace(
    "OUTPUT_DIRECTORY               = Build/Ovmf3264",
    "OUTPUT_DIRECTORY               = Build/Ovmf3264S1",
    1,
)
marker_dsc = "  OvmfPkg/PlatformDxe/Platform.inf"
if marker_dsc not in dsc_out:
    raise RuntimeError(f"DSC anchor not found: {marker_dsc}")
dsc_out = dsc_out.replace(
    marker_dsc,
    marker_dsc + "\n  FWLabPkg/CanaryDxe/CanaryDxe.inf",
    1,
)

# Resolve relative !include directives inside FDF to OvmfPkg/...
fdf_out = fdf_src.replace("!include OvmfPkg", "!include OvmfPkg")
# Keep only insertion of CanaryDxe inside [FV.DXEFV]
marker_fdf = "INF  OvmfPkg/PlatformDxe/Platform.inf"
if marker_fdf not in fdf_out:
    marker_fdf = "INF OvmfPkg/PlatformDxe/Platform.inf"
if marker_fdf not in fdf_out:
    raise RuntimeError("FDF anchor for PlatformDxe not found")
fdf_out = fdf_out.replace(
    marker_fdf,
    marker_fdf + "\nINF  FWLabPkg/CanaryDxe/CanaryDxe.inf",
    1,
)

(build_dir / "OvmfIa32X64S1.dsc").write_text(dsc_out, encoding="utf-8")
(build_dir / "OvmfIa32X64S1.fdf").write_text(fdf_out, encoding="utf-8")
print("[fwlab] Generated S1 DSC/FDF in", build_dir)
PY

# 6. Build CanaryDxe.ffs via S1 DSC, then inject SURGICALLY into OVMF_CODE.s0.fd via EDK II FMMT
#    so ZERO unrelated modules are modified and ONLY DXEFV changes in PCR[0].
CANARY_FFS="${WORKSPACE}/Build/Ovmf3264S1/DEBUG_GCC/FV/Ffs/46574C41-4230-4341-4E41-525930303031CanaryDxe/46574C41-4230-4341-4E41-525930303031.ffs"
if [[ ! -f "${CANARY_FFS}" ]]; then
  echo "[fwlab] Building CanaryDxe.ffs..."
  build -p OvmfIa32X64S1.dsc "${OVMF_FLAGS[@]}"
fi
echo "[fwlab] Injecting CanaryDxe.ffs surgically into OVMF_CODE.s0.fd via FMMT (FV3 = DXEFV)..."
PATH="${EDK2_DIR}/BaseTools/Source/C/bin:${PATH}" \
PYTHONPATH="${EDK2_DIR}/BaseTools/Source/Python" \
  python3 "${EDK2_DIR}/BaseTools/Source/Python/FMMT/FMMT.py" \
  -a "${FW_OUT}/OVMF_CODE.s0.fd" FV3 "${CANARY_FFS}" "${FW_OUT}/OVMF_CODE.s1.fd"
echo "[fwlab] Surgical S1 OVMF ready: ${FW_OUT}/OVMF_CODE.s1.fd"

# 7. Build FwLabBoot.efi & FwLabBootAlt.efi (minimal signed boot loaders)
if [[ ! -f "${FW_OUT}/FwLabBoot.unsigned.efi" || ! -f "${FW_OUT}/FwLabBootAlt.unsigned.efi" ]]; then
  echo "[fwlab] Building FwLabBoot.efi and FwLabBootAlt.efi..."
  build -n "${JOBS}" -a X64 -b RELEASE -t GCC -p FWLabPkg/FWLabPkg.dsc
  cp -f "${WORKSPACE}/Build/FWLabPkg/RELEASE_GCC/X64/FwLabBoot.efi" "${FW_OUT}/FwLabBoot.unsigned.efi"
  cp -f "${WORKSPACE}/Build/FWLabPkg/RELEASE_GCC/X64/FwLabBootAlt.efi" "${FW_OUT}/FwLabBootAlt.unsigned.efi"
fi
echo "[fwlab] FwLabBoot ready:    ${FW_OUT}/FwLabBoot.unsigned.efi"
echo "[fwlab] FwLabBootAlt ready: ${FW_OUT}/FwLabBootAlt.unsigned.efi"

sha256sum "${FW_OUT}/OVMF_CODE.s0.fd" "${FW_OUT}/OVMF_CODE.s1.fd" "${FW_OUT}/OVMF_VARS.empty.fd" "${FW_OUT}/FwLabBoot.unsigned.efi" "${FW_OUT}/FwLabBootAlt.unsigned.efi"
