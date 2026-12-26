#!/usr/bin/env python3
"""Prepare NVRAM scenario images (S2, S4, S4b, S5, S5b) from the frozen baseline OVMF_VARS.fd
so every scenario starts cleanly from post-first-boot state with zero unrelated variable drift.
"""

from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer import pe_auth  # noqa: E402

REPO_DIR = Path(__file__).resolve().parent.parent
WORK_DIR = REPO_DIR / "work"
BASELINE_VARS = WORK_DIR / "baseline" / "OVMF_VARS.fd"
SCEN_DIR = WORK_DIR / "scenarios"
ROGUE_DB_CRT = WORK_DIR / "keys" / "rogue_db.crt"
LEGACY_2011_CRT = WORK_DIR / "keys" / "legacy_db_2011.crt"
LEGACY_2011_EFI = WORK_DIR / "guest" / "BOOTX64.LEGACY2011.EFI"

EFI_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
ROGUE_OWNER_GUID = "46574c41-4230-524f-4755-453030303031"
LEGACY_OWNER_GUID = "46574c41-4230-3230-3131-000000000001"
DBX_OWNER_GUID = "46574c41-4230-4442-5830-000000000001"


def build_load_option(attributes: int, description: str, file_path: bytes) -> bytes:
    """Encode an EFI_LOAD_OPTION struct (UEFI Spec 3.1.3)."""
    desc_utf16 = (description + "\x00").encode("utf-16le")
    return struct.pack("<IH", attributes, len(file_path)) + desc_utf16 + file_path


def end_device_path() -> bytes:
    # End of Hardware Device Path (Type 0x7F, Sub-Type 0xFF, Length 4)
    return struct.pack("<BBH", 0x7F, 0xFF, 4)


def run(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
    return proc.stdout


def prepare_s2(base_vars: Path, out_vars: Path) -> None:
    """S2: Prepend benign Boot0099 to BootOrder + add disabled canary Driver0001 & DriverOrder."""
    dump = json.loads(run(["virt-fw-vars", "-i", str(base_vars), "--output-json", "-"]))
    by_name = {v["name"]: v for v in dump.get("variables", [])}
    if "Boot0002" not in by_name or "BootOrder" not in by_name:
        raise RuntimeError("Baseline NVRAM missing Boot0002 or BootOrder")

    # Copy exact device path bytes from Boot0002 so Boot0099 stays a valid boot option
    b2 = bytes.fromhex(by_name["Boot0002"]["data"])
    _attr, fp_len = struct.unpack_from("<IH", b2, 0)
    desc_off = 6
    while desc_off + 1 < len(b2):
        if b2[desc_off : desc_off + 2] == b"\x00\x00":
            desc_off += 2
            break
        desc_off += 2
    devpath_bytes = b2[desc_off : desc_off + fp_len]

    # LOAD_OPTION_ACTIVE = 1 (boots the same VirtIO ESP cleanly!)
    boot0099 = build_load_option(1, "FWLab Red Boot Entry", devpath_bytes)
    # Inactive canary Driver0001 (attributes=0 -> recorded in NVRAM & measured without crashing boot)
    driver0001 = build_load_option(0, "FWLab Canary Driver", end_device_path())

    cur_order = bytes.fromhex(by_name["BootOrder"]["data"])
    new_boot_order = struct.pack("<H", 0x0099) + cur_order
    driver_order = struct.pack("<H", 0x0001)

    patch_json = {
        "version": dump.get("version", 2),
        "variables": [
            {
                "name": "Boot0099",
                "guid": EFI_GLOBAL_GUID,
                "attr": 7,
                "data": boot0099.hex(),
            },
            {
                "name": "BootOrder",
                "guid": EFI_GLOBAL_GUID,
                "attr": 7,
                "data": new_boot_order.hex(),
            },
            {
                "name": "Driver0001",
                "guid": EFI_GLOBAL_GUID,
                "attr": 7,
                "data": driver0001.hex(),
            },
            {
                "name": "DriverOrder",
                "guid": EFI_GLOBAL_GUID,
                "attr": 7,
                "data": driver_order.hex(),
            },
        ],
    }
    patch_file = SCEN_DIR / "s2_patch.json"
    patch_file.write_text(json.dumps(patch_json, indent=2) + "\n", encoding="utf-8")
    run(["virt-fw-vars", "-i", str(base_vars), "--set-json", str(patch_file), "-o", str(out_vars)])
    print(f"[fwlab-scen] S2 NVRAM prepared: {out_vars}")


def prepare_s4(base_vars: Path, out_vars: Path) -> None:
    """S4: Inject unauthorized attacker certificate into Secure Boot db (physical-access simulation)."""
    run(
        [
            "virt-fw-vars",
            "-i",
            str(base_vars),
            "--add-db",
            ROGUE_OWNER_GUID,
            str(ROGUE_DB_CRT),
            "-o",
            str(out_vars),
        ]
    )
    print(f"[fwlab-scen] S4 NVRAM (rogue db key) prepared: {out_vars}")


def prepare_s4b(base_vars: Path, out_vars: Path) -> None:
    """S4b: Disable Secure Boot (SecureBootEnable=0)."""
    run(
        [
            "virt-fw-vars",
            "-i",
            str(base_vars),
            "--set-false",
            "SecureBootEnable",
            "-o",
            str(out_vars),
        ]
    )
    print(f"[fwlab-scen] S4b NVRAM (SecureBootEnable=0) prepared: {out_vars}")


def prepare_s5(base_vars: Path, out_vars: Path) -> None:
    """S5: Add legacy CA-2011 cert to db WITHOUT revoking the legacy loader hash in dbx."""
    run(
        [
            "virt-fw-vars",
            "-i",
            str(base_vars),
            "--add-db",
            LEGACY_OWNER_GUID,
            str(LEGACY_2011_CRT),
            "-o",
            str(out_vars),
        ]
    )
    print(f"[fwlab-scen] S5 NVRAM (Legacy CA-2011 in db, unrevoked) prepared: {out_vars}")


def prepare_s5b(s5_vars: Path, out_vars: Path) -> None:
    """S5b: Revoke BOOTX64.LEGACY2011.EFI by adding its exact Authenticode SHA-256 hash to dbx."""
    auth_hash = pe_auth.pe_authenticode_sha256(LEGACY_2011_EFI.read_bytes())
    run(
        [
            "virt-fw-vars",
            "-i",
            str(s5_vars),
            "--add-dbx-hash",
            DBX_OWNER_GUID,
            auth_hash,
            "-o",
            str(out_vars),
        ]
    )
    print(f"[fwlab-scen] S5b NVRAM (dbx += {auth_hash[:16]}...) prepared: {out_vars}")


def main() -> int:
    if not BASELINE_VARS.is_file():
        print(f"[fwlab-scen] ERROR: missing {BASELINE_VARS}; run `make baseline` first.", file=sys.stderr)
        return 1
    if not ROGUE_DB_CRT.is_file():
        print(f"[fwlab-scen] ERROR: missing {ROGUE_DB_CRT}; run `make build` first.", file=sys.stderr)
        return 1
    SCEN_DIR.mkdir(parents=True, exist_ok=True)
    prepare_s2(BASELINE_VARS, SCEN_DIR / "OVMF_VARS.s2.fd")
    prepare_s4(BASELINE_VARS, SCEN_DIR / "OVMF_VARS.s4.fd")
    prepare_s4b(BASELINE_VARS, SCEN_DIR / "OVMF_VARS.s4b.fd")
    if LEGACY_2011_CRT.is_file() and LEGACY_2011_EFI.is_file():
        prepare_s5(BASELINE_VARS, SCEN_DIR / "OVMF_VARS.s5.fd")
        prepare_s5b(SCEN_DIR / "OVMF_VARS.s5.fd", SCEN_DIR / "OVMF_VARS.s5b.fd")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
