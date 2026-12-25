#!/usr/bin/env python3
"""Pure-Python PE/COFF Authenticode SHA-256 hasher and PKCS#7 signer extractor."""

from __future__ import annotations

import hashlib
import struct
import subprocess
from pathlib import Path
from typing import Any


def pe_authenticode_sha256(data: bytes) -> str:
    """Compute the Microsoft PE/COFF Authenticode SHA-256 digest (matches UEFI/TPM2 PCR[4] & dbx)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not a PE/MZ image")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")

    coff_off = e_lfanew + 4
    num_sections = struct.unpack_from("<H", data, coff_off + 2)[0]
    size_opt_hdr = struct.unpack_from("<H", data, coff_off + 16)[0]
    opt_off = coff_off + 20
    if opt_off + size_opt_hdr > len(data):
        raise ValueError("Truncated PE optional header")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:  # PE32
        cert_dir_off = opt_off + 128
        num_rva_off = opt_off + 92
    elif magic == 0x20B:  # PE32+
        cert_dir_off = opt_off + 144
        num_rva_off = opt_off + 108
    else:
        raise ValueError(f"Unsupported PE optional header magic: {hex(magic)}")

    checksum_off = opt_off + 64
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    num_rva = struct.unpack_from("<I", data, num_rva_off)[0]
    cert_table_size = 0
    if num_rva > 4 and cert_dir_off + 8 <= opt_off + size_opt_hdr:
        _cert_rva, cert_table_size = struct.unpack_from("<II", data, cert_dir_off)

    h = hashlib.sha256()
    # 1. Header up to CheckSum
    h.update(data[0:checksum_off])
    # 2. Between CheckSum and DataDirectory[4] (Certificate Table)
    if num_rva > 4 and cert_dir_off + 8 <= opt_off + size_opt_hdr:
        h.update(data[checksum_off + 4 : cert_dir_off])
        h.update(data[cert_dir_off + 8 : size_of_headers])
    else:
        h.update(data[checksum_off + 4 : size_of_headers])

    sum_hashed = size_of_headers

    # 3. Sections sorted by PointerToRawData (skip SizeOfRawData == 0)
    sec_table_off = opt_off + size_opt_hdr
    sections: list[tuple[int, int]] = []
    for i in range(num_sections):
        soff = sec_table_off + i * 40
        if soff + 40 > len(data):
            break
        raw_size, raw_ptr = struct.unpack_from("<II", data, soff + 16)
        if raw_size > 0:
            sections.append((raw_ptr, raw_size))
    sections.sort(key=lambda pair: pair[0])

    for raw_ptr, raw_size in sections:
        end = raw_ptr + raw_size
        if end > len(data):
            raise ValueError(f"Section out of bounds: {raw_ptr}+{raw_size} > {len(data)}")
        h.update(data[raw_ptr:end])
        sum_hashed += raw_size

    # 4. Any trailing non-certificate bytes
    file_end = len(data) - cert_table_size
    if sum_hashed < file_end:
        h.update(data[sum_hashed:file_end])

    return h.hexdigest()


def extract_pe_signers(data: bytes) -> list[dict[str, str]]:
    """Extract X.509 signer certificates from the PE/COFF WIN_CERTIFICATE table."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return []
    coff_off = e_lfanew + 4
    size_opt_hdr = struct.unpack_from("<H", data, coff_off + 16)[0]
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:
        cert_dir_off, num_rva_off = opt_off + 128, opt_off + 92
    elif magic == 0x20B:
        cert_dir_off, num_rva_off = opt_off + 144, opt_off + 108
    else:
        return []

    num_rva = struct.unpack_from("<I", data, num_rva_off)[0]
    if num_rva <= 4 or cert_dir_off + 8 > opt_off + size_opt_hdr:
        return []
    cert_rva, cert_size = struct.unpack_from("<II", data, cert_dir_off)
    if cert_rva == 0 or cert_size == 0 or cert_rva + cert_size > len(data):
        return []

    signers: list[dict[str, str]] = []
    off = cert_rva
    end = cert_rva + cert_size
    while off + 8 <= end:
        dw_len, _w_rev, w_type = struct.unpack_from("<IHH", data, off)
        if dw_len < 8 or off + dw_len > end:
            break
        blob = data[off + 8 : off + dw_len]
        if w_type == 2:  # WIN_CERT_TYPE_PKCS_SIGNED_DATA
            proc = subprocess.run(
                ["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
                input=blob,
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0:
                pem_text = proc.stdout.decode("utf-8", errors="replace")
                chunk: list[str] = []
                in_cert = False
                for ln in pem_text.splitlines():
                    if "-----BEGIN CERTIFICATE-----" in ln:
                        chunk = [ln]
                        in_cert = True
                    elif in_cert:
                        chunk.append(ln)
                        if "-----END CERTIFICATE-----" in ln:
                            in_cert = False
                            cert_pem = "\n".join(chunk).encode("ascii")
                            xp = subprocess.run(
                                ["openssl", "x509", "-noout", "-subject", "-issuer", "-fingerprint", "-sha256"],
                                input=cert_pem,
                                capture_output=True,
                                check=False,
                            )
                            if xp.returncode == 0:
                                info: dict[str, str] = {"subject": "", "issuer": "", "sha256": ""}
                                for xln in xp.stdout.decode("utf-8", errors="replace").splitlines():
                                    if xln.startswith("subject="):
                                        info["subject"] = xln.split("=", 1)[1].strip()
                                    elif xln.startswith("issuer="):
                                        info["issuer"] = xln.split("=", 1)[1].strip()
                                    elif "Fingerprint=" in xln:
                                        info["sha256"] = xln.split("=", 1)[1].strip().replace(":", "").lower()
                                signers.append(info)
        # Align to 8-byte boundary per PE/COFF spec
        off += (dw_len + 7) & ~7
    return signers


def inspect_efi_file(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    return {
        "authenticode_sha256": pe_authenticode_sha256(raw),
        "signers": extract_pe_signers(raw),
    }


if __name__ == "__main__":
    import json
    import sys

    print(json.dumps(inspect_efi_file(Path(sys.argv[1])), indent=2))
