#!/usr/bin/env python3
"""Dry-run CA-2011 -> CA-2023 UEFI Secure Boot migration & dbx readiness auditor.
Inspects offline OVMF_VARS.fd (KEK, db, dbx) and FAT32 ESP (.EFI Authenticode SHA-256 + signers)
and predicts which boot binaries break after removing Legacy CA-2011 or applying dbx updates.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR))

from analyzer import flash_manifest as fm  # noqa: E402

WORK_DIR = REPO_DIR / "work"


def _load_default_modern_fps() -> set[str] | None:
    base_manifest = WORK_DIR / "baseline" / "manifest.json"
    if base_manifest.is_file():
        doc = json.loads(base_manifest.read_text(encoding="utf-8"))
        db_certs = doc.get("vars", {}).get("sigdbs", {}).get("db", [])
        fps = {
            str(c.get("sha256", "")).lower()
            for c in db_certs
            if c.get("sha256") and "2011" not in str(c.get("subject", ""))
        }
        if fps:
            return fps
    lab_db = WORK_DIR / "keys" / "db.crt"
    if lab_db.is_file():
        info = fm._pem_cert_info(lab_db.read_text(encoding="utf-8"))
        if info.get("sha256"):
            return {info["sha256"].lower()}
    return None


def assess_migration(
    vars_m: dict[str, Any],
    esp_m: dict[str, Any],
    *,
    vars_path: str = "",
    esp_path: str = "",
    expected_modern_fps: set[str] | None = None,
) -> dict[str, Any]:
    """Pure assessment logic (unit-testable without invoking external binaries)."""
    db_certs = vars_m.get("sigdbs", {}).get("db", [])
    kek_certs = vars_m.get("sigdbs", {}).get("KEK", [])
    raw_dbx_hashes = list(vars_m.get("dbx_sha256", []))
    dbx_real_hashes = {
        h.lower()
        for h in vars_m.get("dbx_real_sha256", raw_dbx_hashes)
        if h and h.lower() != fm.EMPTY_SHA256
    }
    dbx_placeholder_count = int(
        vars_m.get(
            "dbx_placeholder_count",
            sum(1 for h in raw_dbx_hashes if h and h.lower() == fm.EMPTY_SHA256),
        )
    )
    db_subjects = [c.get("subject", "") for c in db_certs]
    db_fps = {str(c.get("sha256", "")).lower() for c in db_certs if c.get("sha256")}
    modern_fps = {fp.lower() for fp in expected_modern_fps} if expected_modern_fps is not None else None

    def _is_legacy(cert: dict[str, Any]) -> bool:
        return "2011" in str(cert.get("subject", ""))

    def _is_modern(cert: dict[str, Any]) -> bool:
        fp = str(cert.get("sha256", "")).lower()
        if modern_fps is not None:
            return fp in modern_fps
        return not _is_legacy(cert)

    has_legacy_2011_db = any(_is_legacy(c) for c in db_certs)
    has_modern_2023_db = any(_is_modern(c) for c in db_certs)

    binaries: list[dict[str, Any]] = []
    will_break = 0
    blocked_now = 0
    for path, info in sorted(esp_m.get("files", {}).items()):
        if not path.upper().endswith(".EFI") or not info.get("present"):
            continue
        auth_h = str(info.get("authenticode_sha256") or "").lower()
        signer_objs = info.get("signers") or []
        signers = [s.get("subject", "") for s in signer_objs]
        sb_valid = info.get("sb_valid")
        if "verified_db_certs" in info:
            trusted_signers = [
                c for c in (info.get("verified_db_certs") or [])
                if str(c.get("sha256", "")).lower() in db_fps
            ]
        elif sb_valid is not False:
            trusted_signers = [
                s for s in signer_objs if str(s.get("sha256", "")).lower() in db_fps
            ]
        else:
            trusted_signers = []
        in_dbx = bool(auth_h and auth_h in dbx_real_hashes)
        signed_legacy_trusted = any(_is_legacy(s) for s in trusted_signers)
        signed_modern_trusted = any(_is_modern(s) for s in trusted_signers)

        if in_dbx:
            current_state = "BLOCKED_BY_DBX"
            post_2023 = "ALREADY_BLOCKED_BY_DBX"
            blocked_now += 1
        elif not signer_objs:
            current_state = "UNSIGNED"
            post_2023 = "WILL_BREAK_UNSIGNED"
            will_break += 1
        elif sb_valid is False:
            current_state = "INVALID_SIGNATURE"
            post_2023 = "WILL_BREAK_INVALID_SIGNATURE"
            will_break += 1
        elif not trusted_signers:
            current_state = "UNTRUSTED_SIGNER"
            post_2023 = "WILL_BREAK_UNTRUSTED_SIGNER"
            will_break += 1
        elif signed_modern_trusted:
            current_state = "ALLOWED_BY_2023_CA"
            post_2023 = "SAFE_ON_2023_CA"
        elif signed_legacy_trusted:
            current_state = "ALLOWED_BY_LEGACY_2011_CA"
            post_2023 = "WILL_BREAK_AFTER_2011_REMOVAL"
            will_break += 1
        else:
            current_state = "UNEXPECTED_DB_CERT"
            post_2023 = "REVIEW_REQUIRED"
            will_break += 1

        binaries.append(
            {
                "path": path,
                "authenticode_sha256": auth_h,
                "signers": signers,
                "in_dbx": in_dbx,
                "current_state": current_state,
                "post_2023_state": post_2023,
            }
        )

    all_safe_2023 = bool(binaries) and all(
        b["post_2023_state"] == "SAFE_ON_2023_CA" for b in binaries
    )
    return {
        "vars_path": vars_path,
        "esp_path": esp_path,
        "secure_boot_enable": vars_m.get("secure_boot_enable"),
        "kek_certs": [c.get("subject", "") for c in kek_certs],
        "db_certs": db_subjects,
        "dbx_sha256_count": len(dbx_real_hashes),
        "dbx_real_revocation_count": len(dbx_real_hashes),
        "dbx_placeholder_count": dbx_placeholder_count,
        "has_legacy_2011_db": has_legacy_2011_db,
        "has_modern_2023_db": has_modern_2023_db,
        "binaries": binaries,
        "summary": {
            "total_efi": len(binaries),
            "will_break_after_2011_removal": will_break,
            "blocked_by_dbx_now": blocked_now,
            "ready_for_2023_only": will_break == 0 and has_modern_2023_db and all_safe_2023,
        },
    }


def audit_migration(
    vars_path: Path,
    esp_path: Path,
    *,
    expected_modern_fps: set[str] | None = None,
) -> dict[str, Any]:
    vars_m = fm.extract_vars_manifest(vars_path)
    db_certs_pem = fm.extract_db_certs_pem(vars_path)
    esp_m = fm.extract_esp_manifest(esp_path, db_certs_pem=db_certs_pem)
    eff_modern = expected_modern_fps if expected_modern_fps is not None else _load_default_modern_fps()
    return assess_migration(
        vars_m,
        esp_m,
        vars_path=str(vars_path),
        esp_path=str(esp_path),
        expected_modern_fps=eff_modern,
    )


def render_report(rep: dict[str, Any]) -> str:
    real_cnt = rep.get("dbx_real_revocation_count", rep["dbx_sha256_count"])
    ph_cnt = rep.get("dbx_placeholder_count", 0)
    dbx_line = f"`{real_cnt}` real"
    if ph_cnt:
        dbx_line += f" (+`{ph_cnt}` empty SHA-256 placeholder from `virt-fw-vars`)"
    lines = [
        "# FWLab CA-2011 -> CA-2023 & dbx Readiness Audit (Dry-Run)",
        "",
        f"- **Varstore:** `{rep['vars_path']}` (SecureBootEnable=`{rep['secure_boot_enable']}`)",
        f"- **ESP:** `{rep['esp_path']}`",
        f"- **KEK certs:** `{rep['kek_certs']}`",
        f"- **db certs:** `{rep['db_certs']}`",
        f"- **dbx SHA-256 revocations:** {dbx_line}",
        "",
        "## ESP Binary Assessment",
    ]
    for b in rep["binaries"]:
        lines.append(
            f"- `{b['path']}` | current=`{b['current_state']}` | post-2011-removal=`{b['post_2023_state']}` | "
            f"signers=`{b['signers']}` | auth_sha256=`{b['authenticode_sha256'][:16]}...`"
        )
    s = rep["summary"]
    lines.extend(
        [
            "",
            "## Verdict",
            f"- Ready for 2023-only db (without breaking boot): **`{s['ready_for_2023_only']}`** "
            f"(will_break=`{s['will_break_after_2011_removal']}`, blocked_by_dbx_now=`{s['blocked_by_dbx_now']}`).",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Dry-run CA-2011 -> CA-2023 & dbx readiness auditor")
    parser.add_argument("--vars", type=Path, default=WORK_DIR / "scenarios" / "OVMF_VARS.s5.fd")
    parser.add_argument("--esp", type=Path, default=WORK_DIR / "scenarios" / "esp.s5.img")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()

    rep = audit_migration(args.vars.resolve(), args.esp.resolve())
    if args.json_out:
        args.json_out.write_text(json.dumps(rep, indent=2) + "\n", encoding="utf-8")
    print(render_report(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
