#!/usr/bin/env python3
"""Host-side offline firmware, NVRAM, X.509 sigdb, and ESP manifest builder."""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any

from analyzer import pe_auth  # noqa: E402

REPO_DIR = Path(__file__).resolve().parent.parent
UEFIEXTRACT_BIN = REPO_DIR / "work" / "build" / "uefiextract" / "uefiextract"
LAB_DB_CERT = REPO_DIR / "work" / "keys" / "db.crt"

EFI_CERT_X509_GUID = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
EFI_CERT_SHA256_GUID = "c1c41626-504c-4092-aca9-41f936934328"
SIGDB_VARS = ("PK", "KEK", "db", "dbx")
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # SHA-256("") placeholder inserted by virt-fw-vars
IGNORED_NOISE_VARS = {"MTC"}  # MonotonicCounter increments naturally on every persistent boot


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_uefiextract_report(report_path: Path) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Parse UEFIExtract `report` output into (executable_modules, volume_containers)."""
    modules: dict[str, dict[str, Any]] = {}
    containers: dict[str, dict[str, Any]] = {}
    if not report_path.is_file():
        return modules, containers
    for raw in report_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) < 6:
            continue
        item_type, subtype, _base, size_hex, crc32 = parts[0], parts[1], parts[2], parts[3], parts[4]
        if item_type != "File" or subtype == "Pad":
            continue
        guid = parts[5].lstrip("- ").strip().upper()
        if len(guid) != 36 or guid.count("-") != 4:
            continue
        name = " | ".join(p for p in parts[6:] if p).strip()
        target = containers if subtype == "Volume image" else modules
        key = guid
        if key in target:
            idx = 2
            while f"{guid}#{idx}" in target:
                idx += 1
            key = f"{guid}#{idx}"
        target[key] = {
            "guid": guid,
            "name": name,
            "subtype": subtype,
            "size": size_hex,
            "crc32": crc32,
        }
    return modules, containers


def extract_code_manifest(ovmf_code: Path) -> dict[str, Any]:
    """Run UEFIExtract offline on OVMF_CODE.fd and return module inventory + containers."""
    if not UEFIEXTRACT_BIN.is_file():
        raise RuntimeError(f"UEFIExtract binary not found at {UEFIEXTRACT_BIN}")
    with tempfile.TemporaryDirectory(prefix="fwlab-uefi-") as td:
        tmp_img = Path(td) / "OVMF_CODE.fd"
        shutil.copy2(ovmf_code, tmp_img)
        subprocess.run(
            [str(UEFIEXTRACT_BIN), str(tmp_img), "report"],
            check=True,
            capture_output=True,
            text=True,
            cwd=td,
        )
        report_file = Path(td) / "OVMF_CODE.fd.report.txt"
        modules, containers = parse_uefiextract_report(report_file)

    return {
        "image_path": str(ovmf_code),
        "image_sha256": sha256_file(ovmf_code),
        "image_size": ovmf_code.stat().st_size,
        "module_count": len(modules),
        "modules": dict(sorted(modules.items())),
        "containers": dict(sorted(containers.items())),
    }


def _describe_der_cert(der_bytes: bytes) -> dict[str, str]:
    fp = hashlib.sha256(der_bytes).hexdigest()
    subject = ""
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject"],
            input=der_bytes,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            subject = proc.stdout.decode("utf-8", errors="replace").strip()
            if subject.startswith("subject="):
                subject = subject[len("subject=") :].strip()
    except OSError:
        pass
    return {"sha256": fp, "subject": subject or "(unparsed X.509)"}


def _der_to_pem(der_bytes: bytes) -> str:
    b64 = base64.b64encode(der_bytes).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def _pem_cert_info(pem_text: str) -> dict[str, str]:
    der_bytes = subprocess.run(
        ["openssl", "x509", "-outform", "DER"],
        input=pem_text.encode("utf-8"),
        capture_output=True,
        check=True,
    ).stdout
    info = _describe_der_cert(der_bytes)
    info["pem"] = pem_text
    return info


def parse_esl_entries(raw: bytes, *, include_pem: bool = False) -> tuple[list[dict[str, str]], list[str]]:
    """Parse EFI_SIGNATURE_LIST into (x509_certs, sha256_hashes)."""
    certs: list[dict[str, str]] = []
    sha256_hashes: list[str] = []
    off = 0
    total = len(raw)
    while off + 28 <= total:
        sig_type = str(uuid.UUID(bytes_le=raw[off : off + 16]))
        list_size, header_size, sig_size = struct.unpack_from("<III", raw, off + 16)
        if list_size < 28 or off + list_size > total or sig_size <= 16:
            break
        cur = off + 28 + header_size
        end = off + list_size
        while cur + sig_size <= end:
            owner = str(uuid.UUID(bytes_le=raw[cur : cur + 16]))
            payload = raw[cur + 16 : cur + sig_size]
            if sig_type == EFI_CERT_X509_GUID:
                info = _describe_der_cert(payload)
                info["owner_guid"] = owner
                if include_pem:
                    info["pem"] = _der_to_pem(payload)
                certs.append(info)
            elif sig_type == EFI_CERT_SHA256_GUID and len(payload) == 32:
                sha256_hashes.append(payload.hex().lower())
            cur += sig_size
        off = end
    return certs, sha256_hashes


def extract_db_certs_pem(ovmf_vars: Path) -> list[dict[str, str]]:
    """Extract enrolled UEFI `db` X.509 certificates as PEM dicts for real `sbverify` validation."""
    proc = subprocess.run(
        ["virt-fw-vars", "-i", str(ovmf_vars), "--output-json", "-"],
        check=True,
        capture_output=True,
        text=True,
    )
    doc = json.loads(proc.stdout)
    out: list[dict[str, str]] = []
    for entry in doc.get("variables", []):
        if str(entry.get("name", "")) != "db":
            continue
        data_hex = str(entry.get("data", ""))
        raw = bytes.fromhex(data_hex) if data_hex else b""
        certs, _hashes = parse_esl_entries(raw, include_pem=True)
        out.extend(certs)
    return out


def verify_efi_against_db_certs(efi_path: Path, db_certs_pem: list[dict[str, str]]) -> dict[str, Any]:
    """Cryptographically verify a PE/COFF EFI binary using `sbverify` against every cert in `db`."""
    verified: list[dict[str, str]] = []
    errors: list[str] = []
    if not db_certs_pem:
        return {"sb_valid": False, "verified_db_certs": [], "sb_detail": "no certificates enrolled in db"}
    with tempfile.TemporaryDirectory(prefix="fwlab-sbv-") as td:
        for idx, cert in enumerate(db_certs_pem):
            pem = cert.get("pem", "")
            if not pem:
                continue
            cert_file = Path(td) / f"db_{idx}.pem"
            cert_file.write_text(pem, encoding="utf-8")
            vp = subprocess.run(
                ["sbverify", "--cert", str(cert_file), str(efi_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if vp.returncode == 0:
                verified.append({"sha256": str(cert.get("sha256", "")).lower(), "subject": str(cert.get("subject", ""))})
            else:
                vp_out = (vp.stdout + vp.stderr).strip()
                if vp_out:
                    errors.append(vp_out.splitlines()[0])
    if verified:
        return {
            "sb_valid": True,
            "verified_db_certs": verified,
            "sb_detail": "Signature verification OK",
        }
    return {
        "sb_valid": False,
        "verified_db_certs": [],
        "sb_detail": errors[0] if errors else "Signature verification failed against all db certs",
    }


def parse_esl_certs(raw: bytes) -> list[dict[str, str]]:
    certs, _hashes = parse_esl_entries(raw)
    return certs


def _decode_boot_order(raw: bytes) -> list[str]:
    return [f"{int.from_bytes(raw[i : i + 2], 'little'):04X}" for i in range(0, len(raw) - 1, 2)]


def _decode_load_option_title(raw: bytes) -> str:
    if len(raw) < 8:
        return ""
    pos = 6
    chars = bytearray()
    while pos + 1 < len(raw):
        pair = raw[pos : pos + 2]
        if pair == b"\x00\x00":
            break
        chars.extend(pair)
        pos += 2
    return chars.decode("utf-16le", errors="replace")


def extract_vars_manifest(ovmf_vars: Path) -> dict[str, Any]:
    """Inspect OVMF_VARS.fd offline via virt-fw-vars while VM is powered off."""
    proc = subprocess.run(
        ["virt-fw-vars", "-i", str(ovmf_vars), "--output-json", "-"],
        check=True,
        capture_output=True,
        text=True,
    )
    doc = json.loads(proc.stdout)
    summary: dict[str, dict[str, Any]] = {}
    sigdbs: dict[str, list[dict[str, str]]] = {}
    dbx_sha256: list[str] = []
    secure_boot_enable: int | None = None
    boot_info: dict[str, Any] = {}

    for entry in doc.get("variables", []):
        name = str(entry.get("name", ""))
        guid = str(entry.get("guid", "")).lower()
        data_hex = str(entry.get("data", ""))
        raw = bytes.fromhex(data_hex) if data_hex else b""
        summary[f"{name}-{guid}"] = {
            "name": name,
            "guid": guid,
            "attr": entry.get("attr"),
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        if name in SIGDB_VARS:
            certs, hashes = parse_esl_entries(raw)
            sigdbs[name] = certs
            if name == "dbx":
                dbx_sha256 = sorted(set(hashes))
        elif name == "SecureBootEnable" and raw:
            secure_boot_enable = int(raw[0])
        elif name in {"BootOrder", "DriverOrder"}:
            boot_info[name] = _decode_boot_order(raw)
        elif name.startswith(("Boot", "Driver")) and len(name) == 8 and name[4:].isalnum():
            boot_info[name] = _decode_load_option_title(raw)

    dbx_real_sha256 = [h for h in dbx_sha256 if h != EMPTY_SHA256]
    dbx_placeholder_count = sum(1 for h in dbx_sha256 if h == EMPTY_SHA256)

    return {
        "image_path": str(ovmf_vars),
        "image_sha256": sha256_file(ovmf_vars),
        "variable_count": len(summary),
        "variables": dict(sorted(summary.items())),
        "sigdbs": sigdbs,
        "dbx_sha256": dbx_sha256,
        "dbx_real_sha256": dbx_real_sha256,
        "dbx_placeholder_count": dbx_placeholder_count,
        "secure_boot_enable": secure_boot_enable,
        "boot_info": dict(sorted(boot_info.items())),
    }


def extract_esp_manifest(
    esp_img: Path,
    db_cert: Path = LAB_DB_CERT,
    db_certs_pem: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Inspect FAT32 ESP image offline via mtools + per-cert `sbverify` + PE Authenticode parser."""
    targets = {
        "/EFI/BOOT/BOOTX64.EFI": True,
        "/EFI/FWLAB/VMLINUZ.EFI": True,
        "/EFI/FWLAB/INITRAMFS.IMG": False,
    }
    effective_db_certs = db_certs_pem
    if effective_db_certs is None and db_cert.is_file():
        effective_db_certs = [_pem_cert_info(db_cert.read_text(encoding="utf-8"))]
    files: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="fwlab-esp-") as td:
        for rel, is_efi in targets.items():
            dst = Path(td) / Path(rel).name
            proc = subprocess.run(
                ["mcopy", "-n", "-i", str(esp_img), f"::{rel}", str(dst)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not dst.is_file():
                files[rel] = {
                    "present": False,
                    "size": 0,
                    "sha256": "",
                    "sb_valid": False if is_efi else None,
                    "verified_db_certs": [],
                }
                continue
            sb_valid: bool | None = None
            sb_detail = ""
            verified_db_certs: list[dict[str, str]] = []
            auth_sha256 = ""
            signers: list[dict[str, str]] = []
            if is_efi:
                pe_error = ""
                try:
                    pe_info = pe_auth.inspect_efi_file(dst)
                    auth_sha256 = pe_info["authenticode_sha256"]
                    signers = pe_info["signers"]
                except Exception as exc:
                    pe_error = f"PE parse error: {exc}"
                    sb_detail = pe_error
                if effective_db_certs is not None:
                    vres = verify_efi_against_db_certs(dst, effective_db_certs)
                    sb_valid = vres["sb_valid"]
                    verified_db_certs = vres["verified_db_certs"]
                    if vres["sb_detail"]:
                        sb_detail = vres["sb_detail"]
                    elif pe_error:
                        sb_detail = pe_error
                else:
                    sb_valid = False
                    sb_detail = pe_error or "no db certificate available for verification"
            files[rel] = {
                "present": True,
                "size": dst.stat().st_size,
                "sha256": sha256_file(dst),
                "authenticode_sha256": auth_sha256,
                "signers": signers,
                "sb_valid": sb_valid,
                "verified_db_certs": verified_db_certs,
                "sb_detail": sb_detail,
            }
    return {
        "image_path": str(esp_img),
        "image_sha256": sha256_file(esp_img),
        "files": files,
    }


def build_offline_manifest(run_dir: Path) -> dict[str, Any]:
    code_path = run_dir / "OVMF_CODE.fd"
    vars_path = run_dir / "OVMF_VARS.fd"
    esp_path = run_dir / "esp.img"
    db_certs_pem = extract_db_certs_pem(vars_path)
    return {
        "images": {
            "OVMF_CODE.fd": sha256_file(code_path),
            "OVMF_VARS.fd": sha256_file(vars_path),
            "esp.img": sha256_file(esp_path),
        },
        "code": extract_code_manifest(code_path),
        "vars": extract_vars_manifest(vars_path),
        "esp": extract_esp_manifest(esp_path, db_certs_pem=db_certs_pem),
    }


def diff_code_manifests(base: dict[str, Any], cur: dict[str, Any]) -> dict[str, Any]:
    b_mods = base.get("modules", {})
    c_mods = cur.get("modules", {})
    added = []
    removed = []
    changed = []
    for k in sorted(set(b_mods) | set(c_mods)):
        if k not in b_mods:
            added.append({"key": k, **c_mods[k]})
        elif k not in c_mods:
            removed.append({"key": k, **b_mods[k]})
        elif b_mods[k].get("crc32") != c_mods[k].get("crc32") or b_mods[k].get("size") != c_mods[k].get("size"):
            changed.append({"key": k, "baseline": b_mods[k], "current": c_mods[k]})
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "baseline_count": len(b_mods),
        "current_count": len(c_mods),
    }


def diff_vars_manifests(base: dict[str, Any], cur: dict[str, Any]) -> dict[str, Any]:
    b_vars = base.get("variables", {})
    c_vars = cur.get("variables", {})
    added = []
    removed = []
    changed = []
    boot_counter_changed = False
    for k in sorted(set(b_vars) | set(c_vars)):
        if k not in b_vars:
            added.append({"key": k, **c_vars[k]})
        elif k not in c_vars:
            removed.append({"key": k, **b_vars[k]})
        elif b_vars[k].get("sha256") != c_vars[k].get("sha256"):
            if c_vars[k].get("name") in IGNORED_NOISE_VARS:
                boot_counter_changed = True
                continue
            changed.append({"key": k, "baseline": b_vars[k], "current": c_vars[k]})

    # Diff X.509 certificates inside PK / KEK / db / dbx
    cert_diff: dict[str, dict[str, list[dict[str, str]]]] = {}
    b_dbs = base.get("sigdbs", {})
    c_dbs = cur.get("sigdbs", {})
    for db_name in SIGDB_VARS:
        b_map = {c["sha256"]: c for c in b_dbs.get(db_name, [])}
        c_map = {c["sha256"]: c for c in c_dbs.get(db_name, [])}
        c_add = [c_map[h] for h in sorted(set(c_map) - set(b_map))]
        c_rem = [b_map[h] for h in sorted(set(b_map) - set(c_map))]
        if c_add or c_rem:
            cert_diff[db_name] = {"added": c_add, "removed": c_rem}

    b_dbx_h = {h for h in base.get("dbx_real_sha256", base.get("dbx_sha256", [])) if h != EMPTY_SHA256}
    c_dbx_h = {h for h in cur.get("dbx_real_sha256", cur.get("dbx_sha256", [])) if h != EMPTY_SHA256}

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "boot_counter_changed": boot_counter_changed,
        "cert_diff": cert_diff,
        "dbx_hashes_added": sorted(c_dbx_h - b_dbx_h),
        "dbx_hashes_removed": sorted(b_dbx_h - c_dbx_h),
        "dbx_placeholder_count": int(cur.get("dbx_placeholder_count", sum(1 for h in cur.get("dbx_sha256", []) if h == EMPTY_SHA256))),
        "baseline_sb_enable": base.get("secure_boot_enable"),
        "current_sb_enable": cur.get("secure_boot_enable"),
        "baseline_boot_info": base.get("boot_info", {}),
        "current_boot_info": cur.get("boot_info", {}),
    }


def diff_esp_manifests(base: dict[str, Any], cur: dict[str, Any]) -> dict[str, Any]:
    b_files = base.get("files", {})
    c_files = cur.get("files", {})
    changed = []
    invalid_sigs = []
    for path in sorted(set(b_files) | set(c_files)):
        bf = b_files.get(path, {})
        cf = c_files.get(path, {})
        if bf.get("sha256") != cf.get("sha256") or bf.get("present") != cf.get("present"):
            changed.append({"path": path, "baseline": bf, "current": cf})
        if cf.get("sb_valid") is False:
            invalid_sigs.append({"path": path, "detail": cf.get("sb_detail", "signature invalid")})
    return {"changed_files": changed, "invalid_signatures": invalid_sigs}


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1]).resolve()
    print(json.dumps(build_offline_manifest(target), indent=2))
