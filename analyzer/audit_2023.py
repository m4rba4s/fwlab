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


def audit_migration(vars_path: Path, esp_path: Path) -> dict[str, Any]:
    vars_m = fm.extract_vars_manifest(vars_path)
    esp_m = fm.extract_esp_manifest(esp_path)
    db_certs = vars_m.get("sigdbs", {}).get("db", [])
    kek_certs = vars_m.get("sigdbs", {}).get("KEK", [])
    dbx_hashes = set(vars_m.get("dbx_sha256", []))
    db_subjects = [c.get("subject", "") for c in db_certs]

    has_legacy_2011_db = any("2011" in s for s in db_subjects)
    has_modern_2023_db = any(("2011" not in s and "Rogue" not in s) for s in db_subjects)

    binaries: list[dict[str, Any]] = []
    will_break = 0
    blocked_now = 0
    for path, info in sorted(esp_m.get("files", {}).items()):
        if not path.upper().endswith(".EFI") or not info.get("present"):
            continue
        auth_h = str(info.get("authenticode_sha256") or "").lower()
        signers = [s.get("subject", "") for s in (info.get("signers") or [])]
        in_dbx = bool(auth_h and auth_h in dbx_hashes)
        signed_legacy = any("2011" in s for s in signers)
        signed_modern = any(("2011" not in s and "Rogue" not in s) for s in signers) and bool(signers)

        if in_dbx:
            current_state = "BLOCKED_BY_DBX"
            post_2023 = "ALREADY_BLOCKED_BY_DBX"
            blocked_now += 1
        elif not signers:
            current_state = "UNTRUSTED_OR_UNSIGNED"
            post_2023 = "WILL_BREAK_UNSIGNED"
            will_break += 1
        elif signed_legacy and has_legacy_2011_db:
            current_state = "ALLOWED_BY_LEGACY_2011_CA"
            post_2023 = "WILL_BREAK_AFTER_2011_REMOVAL"
            will_break += 1
        elif signed_modern and has_modern_2023_db:
            current_state = "ALLOWED_BY_2023_CA"
            post_2023 = "SAFE_ON_2023_CA"
        else:
            current_state = "ALLOWED_BY_OTHER_DB_CERT" if any(s in db_subjects for s in signers) else "UNTRUSTED_SIGNER"
            post_2023 = "REVIEW_REQUIRED"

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

    return {
        "vars_path": str(vars_path),
        "esp_path": str(esp_path),
        "secure_boot_enable": vars_m.get("secure_boot_enable"),
        "kek_certs": [c.get("subject", "") for c in kek_certs],
        "db_certs": db_subjects,
        "dbx_sha256_count": len(dbx_hashes),
        "has_legacy_2011_db": has_legacy_2011_db,
        "has_modern_2023_db": has_modern_2023_db,
        "binaries": binaries,
        "summary": {
            "total_efi": len(binaries),
            "will_break_after_2011_removal": will_break,
            "blocked_by_dbx_now": blocked_now,
            "ready_for_2023_only": will_break == 0 and has_modern_2023_db,
        },
    }


def render_report(rep: dict[str, Any]) -> str:
    lines = [
        "# FWLab CA-2011 -> CA-2023 & dbx Readiness Audit (Dry-Run)",
        "",
        f"- **Varstore:** `{rep['vars_path']}` (SecureBootEnable=`{rep['secure_boot_enable']}`)",
        f"- **ESP:** `{rep['esp_path']}`",
        f"- **KEK certs:** `{rep['kek_certs']}`",
        f"- **db certs:** `{rep['db_certs']}`",
        f"- **dbx SHA-256 revocations:** `{rep['dbx_sha256_count']}`",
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
