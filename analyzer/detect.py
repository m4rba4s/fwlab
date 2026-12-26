#!/usr/bin/env python3
"""FWLab detector: offline flash/NVRAM/X.509/dbx/ESP diff,
TPM2 event log replay, Host-vs-Guest trust comparison, and per-alert remediation.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR))

from analyzer import flash_manifest as fm  # noqa: E402
from analyzer import tpm_audit as ta  # noqa: E402

WORK_DIR = REPO_DIR / "work"
BASELINE_DIR = WORK_DIR / "baseline"
ACTIVE_DIR = WORK_DIR / "active"

CANARY_MARKER = "FWLAB_S1_CANARY_ACTIVE"
CANARY_VAR_PREFIX = "FWLabCanary"

REMEDIATION_MAP: dict[str, str] = {
    "flash_code_hash_changed": "Reflash golden signed OVMF_CODE.fd / SPI image and re-run `make reset` + `make detect` to confirm PCR[0] returns to baseline.",
    "flash_vars_hash_changed": "Inspect offline NVRAM diff (`virt-fw-vars`) to identify changed variables, restore baseline `OVMF_VARS.fd` if unauthorized, and re-verify PCR[1]/PCR[7].",
    "esp_hash_changed": "Inspect the changed FAT32 ESP image contents offline via `mtools`/`sbverify`; restore golden ESP image if unauthorized.",
    "flash_manifest_module_added": "Audit the added FFS GUID/PE32 via UEFIExtract, remove unauthorized DXE driver from FV.DXEFV, rebuild/re-sign firmware image.",
    "flash_manifest_module_removed": "Confirm whether firmware module removal matches an intentional vendor update; otherwise reflash golden firmware image.",
    "flash_manifest_module_modified": "Compare modified FFS modules against reproducible build artifacts; re-flash verified vendor image.",
    "nvram_offline_diff": "Review added/removed/modified EFI variables (excluding expected `MTC` counter) against baseline using `virt-fw-vars`.",
    "nvram_boot_config_changed": "Remove unauthorized Boot####/Driver#### entries, restore expected BootOrder via `virt-fw-vars` / efibootmgr, and protect firmware setup with password + lockdown.",
    "esp_file_modified": "Restore baseline signed bootloader (/EFI/BOOT/BOOTX64.EFI) onto ESP and investigate write access to /boot/efi.",
    "esp_signature_invalid": "Replace unsigned, tampered, or untrusted-signer EFI binary with one signed by a trusted `db` key; keep Secure Boot enabled with SMM_REQUIRE=TRUE.",
    "secure_boot_blocked_execution": "Expected defensive control: Secure Boot refused unsigned or dbx-revoked code. Keep incident evidence and restore verified ESP binary.",
    "secure_boot_db_key_drift": "Audit unauthorized or legacy X.509 certificate in `db`/`KEK`/`PK`, rotate to 2023 CA, remove obsolete certs, and verify PCR[7].",
    "secure_boot_disabled": "Re-enable `SecureBootEnable=1` (and verify `SetupMode=0` + `PK` enrolled), then confirm PCR[7] and guest `SecureBoot=1`.",
    "legacy_signed_loader_unrevoked": "Run `make audit-2023` to verify ESP readiness, upgrade bootloader to 2023 CA signature, then apply `dbx` Authenticode SHA-256 revocation (see S5b/S5c).",
    "dbx_revocation_active": "Revocation hash added to UEFI `dbx`. Verify modern 2023-signed ESP still boots cleanly (S5c) before fleet rollout.",
    "debugcon_canary_marker": "Investigate firmware debug/serial log marker from unauthorized DXE execution.",
    "guest_volatile_canary_var": "Volatile runtime UEFI variable absent from offline NVRAM confirms early-boot DXE code execution; reflash firmware image and reboot.",
    "tpm_pcr_changed": "Use `tpm2_eventlog` causal event diff to pinpoint the exact boot stage (PCR[0]=FW, PCR[1]=config/boot vars, PCR[4]=boot apps, PCR[7]=Secure Boot policy) before resealing secrets.",
    "tpm_eventlog_missing": "Fail-closed alert: TCG2 event log is absent or empty on a booted guest. Restore intact securityfs/boot capture and investigate tampering before trusting platform state.",
    "tpm_pcr_telemetry_missing": "Fail-closed alert: One or more firmware PCR[0..7] values are missing or malformed in guest telemetry. Re-collect verified TPM measurements before trusting the host.",
    "tpm_quote_verification_failed": "Cryptographic TPM 2.0 quote verification against the host-pinned AK and per-boot nonce failed. Treat guest PCR telemetry as untrusted and investigate replay or spoofing.",
    "tpm_replay_mismatch_guest_vs_eventlog": "Treat guest TPM telemetry as untrusted: guest PCR[0..7] values diverge from the TCG2 event log replay. Investigate kernel/agent tampering or truncated event logs.",
}


def capture_baseline(active_dir: Path, baseline_dir: Path) -> dict[str, Any]:
    """Freeze a clean S0 run into work/baseline/ with hashes, UEFI/NVRAM/ESP manifest, and TPM log."""
    if baseline_dir.exists():
        shutil.rmtree(baseline_dir)
    baseline_dir.mkdir(parents=True, exist_ok=True)
    for name in (
        "OVMF_CODE.fd",
        "OVMF_VARS.fd",
        "esp.img",
        "eventlog.bin",
        "quote.msg",
        "quote.sig",
        "quote.pcr",
        "guest_telemetry.json",
        "ovmf_debug.log",
        "guest_console.log",
        "run_meta.json",
    ):
        src = active_dir / name
        if src.is_file():
            shutil.copy2(src, baseline_dir / name)
    ak_src = WORK_DIR / "firmware" / "tpm_ak.pem"
    if ak_src.is_file():
        shutil.copy2(ak_src, baseline_dir / "tpm_ak.pem")
    if (active_dir / "tpmstate").is_dir():
        shutil.copytree(active_dir / "tpmstate", baseline_dir / "tpmstate")

    manifest = fm.build_offline_manifest(baseline_dir)
    events = ta.parse_eventlog(baseline_dir / "eventlog.bin")
    guest = json.loads((baseline_dir / "guest_telemetry.json").read_text(encoding="utf-8"))
    replayed = ta.replay_pcrs_sha256(events)
    mismatches = ta.verify_replay_matches_guest(replayed, guest.get("pcr_sha256", {}))

    (baseline_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (baseline_dir / "eventlog.json").write_text(json.dumps(events, indent=2) + "\n", encoding="utf-8")
    hashes = {
        "images": manifest["images"],
        "module_count": manifest["code"]["module_count"],
        "variable_count": manifest["vars"]["variable_count"],
        "pcr_sha256_replayed": replayed,
        "pcr_replay_mismatches_vs_guest": mismatches,
        "secure_boot": guest.get("efivars_decoded", {}).get("SecureBoot"),
        "setup_mode": guest.get("efivars_decoded", {}).get("SetupMode"),
    }
    (baseline_dir / "hashes.json").write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8")
    return hashes


def detect_against_baseline(active_dir: Path, baseline_dir: Path) -> dict[str, Any]:
    """Compare active run against baseline (handles both booted and Secure-Boot-blocked runs)."""
    base_manifest = json.loads((baseline_dir / "manifest.json").read_text(encoding="utf-8"))
    base_events = json.loads((baseline_dir / "eventlog.json").read_text(encoding="utf-8"))
    base_guest = json.loads((baseline_dir / "guest_telemetry.json").read_text(encoding="utf-8"))
    base_hashes = json.loads((baseline_dir / "hashes.json").read_text(encoding="utf-8"))

    cur_manifest = fm.build_offline_manifest(active_dir)
    cur_meta = json.loads((active_dir / "run_meta.json").read_text(encoding="utf-8"))
    cur_guest_path = active_dir / "guest_telemetry.json"
    cur_guest = json.loads(cur_guest_path.read_text(encoding="utf-8")) if cur_guest_path.is_file() else {}
    boot_blocked = bool(cur_meta.get("boot_blocked_by_secure_boot", False))

    eventlog_path = active_dir / "eventlog.bin"
    base_pcrs = base_hashes["pcr_sha256_replayed"]
    missing_eventlog = False
    missing_pcr_indices: list[int] = []
    if eventlog_path.is_file() and eventlog_path.stat().st_size > 0:
        cur_events = ta.parse_eventlog(eventlog_path)
        cur_pcrs = ta.replay_pcrs_sha256(cur_events)
        replay_mismatches = ta.verify_replay_matches_guest(cur_pcrs, cur_guest.get("pcr_sha256", {}))
        tpm_diff = ta.diff_eventlogs_and_pcrs(base_events, cur_events, base_pcrs, cur_pcrs)
    else:
        cur_events = []
        cur_pcrs = {}
        replay_mismatches = []
        if boot_blocked:
            tpm_diff = {"changed_pcrs": [], "changed_pcr_indices": [], "note": "No guest eventlog (boot blocked before OS handoff)."}
        else:
            missing_eventlog = True
            tpm_diff = {"changed_pcrs": [], "changed_pcr_indices": [], "note": "CRITICAL: Event log missing on booted run (fail-closed)."}

    if not boot_blocked:
        guest_pcrs = cur_guest.get("pcr_sha256", {}) if isinstance(cur_guest.get("pcr_sha256"), dict) else {}
        for i in range(8):
            val = str(guest_pcrs.get(str(i), "")).strip().lower()
            if len(val) != 64 or any(ch not in "0123456789abcdef" for ch in val):
                missing_pcr_indices.append(i)

    quote_ak_path = baseline_dir / "tpm_ak.pem"
    quote_nonce = str(cur_meta.get("attestation_nonce") or "")
    tpm_quote_verified: bool | None = None
    tpm_quote_detail = ""
    if not boot_blocked and quote_ak_path.is_file():
        qres = ta.verify_tpm_quote(
            quote_ak_path,
            active_dir / "quote.msg",
            active_dir / "quote.sig",
            active_dir / "quote.pcr",
            quote_nonce,
            cur_pcrs,
        )
        tpm_quote_verified = bool(qres["ok"])
        tpm_quote_detail = str(qres["detail"])

    code_diff = fm.diff_code_manifests(base_manifest["code"], cur_manifest["code"])
    vars_diff = fm.diff_vars_manifests(base_manifest["vars"], cur_manifest["vars"])
    esp_diff = fm.diff_esp_manifests(base_manifest.get("esp", {}), cur_manifest.get("esp", {}))

    debug_text = (
        (active_dir / "ovmf_debug.log").read_text(encoding="utf-8", errors="replace")
        if (active_dir / "ovmf_debug.log").is_file()
        else ""
    )
    canary_debug_lines = [ln.strip() for ln in debug_text.splitlines() if CANARY_MARKER in ln or "[FWLAB-CANARY-DXE]" in ln]

    guest_canary_vars = [v for v in cur_guest.get("efivar_list", []) if v.startswith(CANARY_VAR_PREFIX)]
    base_canary_vars = [v for v in base_guest.get("efivar_list", []) if v.startswith(CANARY_VAR_PREFIX)]
    new_guest_vars = (
        sorted(set(cur_guest.get("efivar_list", [])) - set(base_guest.get("efivar_list", [])))
        if cur_guest.get("complete")
        else []
    )

    raw_dbx = cur_manifest["vars"].get("dbx_sha256", [])
    cur_dbx_set = {
        h.lower()
        for h in cur_manifest["vars"].get("dbx_real_sha256", raw_dbx)
        if h and h.lower() != fm.EMPTY_SHA256
    }
    cur_db_fps = {
        str(c.get("sha256", "")).lower()
        for c in cur_manifest["vars"].get("sigdbs", {}).get("db", [])
        if c.get("sha256")
    }
    esp_files = cur_manifest.get("esp", {}).get("files", {})
    legacy_unrevoked: list[str] = []
    dbx_matched_esp: list[str] = []
    truly_unsigned: list[dict[str, str]] = []
    for path, finfo in esp_files.items():
        if not path.upper().endswith(".EFI") or not finfo.get("present"):
            continue
        signers = finfo.get("signers") or []
        auth_h = str(finfo.get("authenticode_sha256") or "").lower()
        sb_valid = finfo.get("sb_valid")
        if "verified_db_certs" in finfo:
            verified_certs = [
                c for c in (finfo.get("verified_db_certs") or [])
                if str(c.get("sha256", "")).lower() in cur_db_fps
            ]
        elif sb_valid is True:
            verified_certs = [s for s in signers if str(s.get("sha256", "")).lower() in cur_db_fps]
        else:
            verified_certs = []
        verified_subjects = [str(c.get("subject", "")) for c in verified_certs]
        if auth_h and auth_h in cur_dbx_set:
            dbx_matched_esp.append(f"{path} ({auth_h[:16]}...)")
        if not signers:
            truly_unsigned.append({"path": path, "detail": finfo.get("sb_detail", "no PKCS#7 signature")})
        elif sb_valid is not True or not verified_certs:
            detail = str(finfo.get("sb_detail") or "").strip()
            if not detail or detail == "Signature verification OK":
                subj_txt = ", ".join(str(s.get("subject", "")) for s in signers)
                detail = f"untrusted signer (not verified against db): {subj_txt}"
            truly_unsigned.append({"path": path, "detail": detail})
        elif any("2011" in subj for subj in verified_subjects) and auth_h not in cur_dbx_set:
            legacy_unrevoked.append(f"{path} (signed by {verified_subjects[0]}, sha256={auth_h[:16]}...)")

    alerts: list[dict[str, Any]] = []

    if cur_manifest["images"]["OVMF_CODE.fd"] != base_manifest["images"]["OVMF_CODE.fd"]:
        alerts.append(
            {
                "id": "flash_code_hash_changed",
                "source": "host_offline",
                "severity": "critical",
                "detail": f"OVMF_CODE.fd SHA-256 changed: {base_manifest['images']['OVMF_CODE.fd'][:16]}... -> {cur_manifest['images']['OVMF_CODE.fd'][:16]}...",
            }
        )
    if cur_manifest["images"]["OVMF_VARS.fd"] != base_manifest["images"]["OVMF_VARS.fd"]:
        if vars_diff["added"] or vars_diff["removed"] or vars_diff["changed"]:
            alerts.append(
                {
                    "id": "flash_vars_hash_changed",
                    "source": "host_offline",
                    "severity": "high",
                    "detail": "OVMF_VARS.fd SHA-256 changed vs baseline",
                }
            )
    if cur_manifest["images"]["esp.img"] != base_manifest["images"]["esp.img"]:
        alerts.append(
            {
                "id": "esp_hash_changed",
                "source": "host_offline",
                "severity": "high",
                "detail": f"ESP SHA-256 changed: {base_manifest['images']['esp.img'][:16]}... -> {cur_manifest['images']['esp.img'][:16]}...",
            }
        )
    if esp_diff["changed_files"]:
        alerts.append(
            {
                "id": "esp_file_modified",
                "source": "host_offline_esp",
                "severity": "critical",
                "detail": "Modified ESP file(s): "
                + ", ".join(
                    f"{f['path']} ({f['baseline'].get('sha256','')[:12]}... -> {f['current'].get('sha256','')[:12]}...)"
                    for f in esp_diff["changed_files"]
                ),
            }
        )
    if truly_unsigned:
        alerts.append(
            {
                "id": "esp_signature_invalid",
                "source": "host_offline_sbverify",
                "severity": "critical",
                "detail": "Unsigned/unverifiable EFI binary: "
                + ", ".join(f"{s['path']} ({s['detail']})" for s in truly_unsigned),
            }
        )
    esp_diff["untrusted_or_unsigned"] = truly_unsigned
    if legacy_unrevoked:
        alerts.append(
            {
                "id": "legacy_signed_loader_unrevoked",
                "source": "host_offline_pe_auth",
                "severity": "high",
                "detail": "Legacy CA-2011 signed binary allowed (missing from dbx): " + ", ".join(legacy_unrevoked),
            }
        )
    if vars_diff["dbx_hashes_added"] or dbx_matched_esp:
        ph_cnt = int(vars_diff.get("dbx_placeholder_count", 0))
        ph_note = f" (excl. {ph_cnt} empty SHA-256 placeholder)" if ph_cnt else ""
        alerts.append(
            {
                "id": "dbx_revocation_active",
                "source": "host_offline_esl_dbx",
                "severity": "medium",
                "detail": f"dbx SHA-256 revocations added={len(vars_diff['dbx_hashes_added'])}{ph_note} "
                f"matching_esp={dbx_matched_esp}",
            }
        )
    if boot_blocked:
        alerts.append(
            {
                "id": "secure_boot_blocked_execution",
                "source": "host_debugcon",
                "severity": "high",
                "detail": "OVMF Secure Boot blocked execution: " + "; ".join(cur_meta.get("sb_denial_lines", [])[:3]),
            }
        )
    if code_diff["added"]:
        alerts.append(
            {
                "id": "flash_manifest_module_added",
                "source": "host_offline_uefiextract",
                "severity": "critical",
                "detail": f"{len(code_diff['added'])} FFS module(s) added: "
                + ", ".join(f"{m['name'] or 'unnamed'} ({m['guid']})" for m in code_diff["added"]),
            }
        )
    if code_diff["removed"]:
        alerts.append(
            {
                "id": "flash_manifest_module_removed",
                "source": "host_offline_uefiextract",
                "severity": "high",
                "detail": f"{len(code_diff['removed'])} FFS module(s) removed",
            }
        )
    if code_diff["changed"]:
        alerts.append(
            {
                "id": "flash_manifest_module_modified",
                "source": "host_offline_uefiextract",
                "severity": "critical",
                "detail": f"{len(code_diff['changed'])} FFS module(s) modified: "
                + ", ".join(f"{m['current']['name'] or 'unnamed'} ({m['current']['guid']})" for m in code_diff["changed"][:8]),
            }
        )

    if vars_diff["added"] or vars_diff["removed"] or vars_diff["changed"]:
        alerts.append(
            {
                "id": "nvram_offline_diff",
                "source": "host_offline_virt_fw_vars",
                "severity": "high",
                "detail": f"Offline NVRAM diff (excl. MTC): +{len(vars_diff['added'])} -{len(vars_diff['removed'])} ~{len(vars_diff['changed'])}",
            }
        )

    if vars_diff["baseline_boot_info"] != vars_diff["current_boot_info"]:
        b_keys = vars_diff["baseline_boot_info"]
        c_keys = vars_diff["current_boot_info"]
        added_k = sorted(set(c_keys) - set(b_keys))
        mod_k = sorted(k for k in set(b_keys) & set(c_keys) if b_keys[k] != c_keys[k])
        alerts.append(
            {
                "id": "nvram_boot_config_changed",
                "source": "host_offline_virt_fw_vars",
                "severity": "critical",
                "detail": f"Boot/Driver config drift — added={added_k} modified={mod_k} "
                f"BootOrder={b_keys.get('BootOrder')}->{c_keys.get('BootOrder')} "
                f"DriverOrder={b_keys.get('DriverOrder')}->{c_keys.get('DriverOrder')}",
            }
        )

    if vars_diff["cert_diff"]:
        parts = []
        for db_name, cd in vars_diff["cert_diff"].items():
            for c in cd["added"]:
                parts.append(f"+{db_name}[{c['subject']} sha256={c['sha256'][:16]}...]")
            for c in cd["removed"]:
                parts.append(f"-{db_name}[{c['subject']} sha256={c['sha256'][:16]}...]")
        alerts.append(
            {
                "id": "secure_boot_db_key_drift",
                "source": "host_offline_esl_x509",
                "severity": "critical",
                "detail": "Secure Boot signature database modified: " + "; ".join(parts),
            }
        )

    sb_off_offline = vars_diff["current_sb_enable"] == 0 and vars_diff["baseline_sb_enable"] == 1
    sb_off_guest = cur_guest.get("complete") and cur_guest.get("efivars_decoded", {}).get("SecureBoot") == 0
    if sb_off_offline or sb_off_guest:
        alerts.append(
            {
                "id": "secure_boot_disabled",
                "source": "host_and_guest",
                "severity": "critical",
                "detail": f"Secure Boot disabled (offline SecureBootEnable={vars_diff['current_sb_enable']}, guest SecureBoot={cur_guest.get('efivars_decoded', {}).get('SecureBoot')})",
            }
        )

    if missing_eventlog:
        alerts.append(
            {
                "id": "tpm_eventlog_missing",
                "source": "host_vs_guest",
                "severity": "critical",
                "detail": "TCG2 binary_bios_measurements event log missing or empty on non-blocked boot (fail-closed).",
            }
        )
    if missing_pcr_indices:
        alerts.append(
            {
                "id": "tpm_pcr_telemetry_missing",
                "source": "host_vs_guest",
                "severity": "critical",
                "detail": f"Guest TPM2 SHA-256 PCR telemetry missing or invalid for PCR(s): {missing_pcr_indices} (fail-closed).",
            }
        )
    if tpm_quote_verified is False:
        alerts.append(
            {
                "id": "tpm_quote_verification_failed",
                "source": "host_tpm2_checkquote",
                "severity": "critical",
                "detail": f"TPM2 quote verification failed: {tpm_quote_detail}",
            }
        )
    if tpm_diff["changed_pcrs"]:
        alerts.append(
            {
                "id": "tpm_pcr_changed",
                "source": "tpm2_eventlog_and_guest",
                "severity": "critical",
                "detail": f"TPM2 SHA-256 PCR(s) changed: {tpm_diff['changed_pcr_indices']}",
            }
        )
    if replay_mismatches:
        alerts.append(
            {
                "id": "tpm_replay_mismatch_guest_vs_eventlog",
                "source": "host_vs_guest",
                "severity": "critical",
                "detail": f"Guest PCR bank diverges from event log replay on PCR(s): {replay_mismatches}",
            }
        )
    if canary_debug_lines:
        alerts.append(
            {
                "id": "debugcon_canary_marker",
                "source": "host_debugcon",
                "severity": "high",
                "detail": canary_debug_lines[0],
            }
        )
    if guest_canary_vars and not base_canary_vars:
        alerts.append(
            {
                "id": "guest_volatile_canary_var",
                "source": "guest_efivarfs",
                "severity": "high",
                "detail": f"New volatile runtime UEFI variable visible in guest efivarfs (absent from offline OVMF_VARS.fd): {guest_canary_vars}",
            }
        )

    remediations = []
    seen_rem = set()
    for a in alerts:
        aid = a["id"]
        if aid in REMEDIATION_MAP and aid not in seen_rem:
            remediations.append({"alert_id": aid, "action": REMEDIATION_MAP[aid]})
            seen_rem.add(aid)

    if missing_eventlog or missing_pcr_indices:
        lesson = "Missing TPM2 event log or PCR[0..7] telemetry fails closed — platform state cannot be trusted without complete measurements."
    elif tpm_quote_verified is False:
        lesson = "TPM2 cryptographic quote failed verification against the pinned AK and per-boot nonce — guest telemetry cannot be trusted."
    elif boot_blocked and dbx_matched_esp:
        lesson = "UEFI `dbx` blocked the revoked legacy CA-2011 loader even though Legacy CA-2011 remains in `db`."
    elif boot_blocked:
        lesson = "Secure Boot blocked execution before Linux could start — offline host inspection (ESP + sbverify + debugcon) is how IR confirms the blocked attack."
    elif sb_off_offline or sb_off_guest:
        lesson = (
            "Secure Boot is disabled (SecureBootEnable=0 / SecureBoot=0) — unsigned or tampered "
            "bootloaders can now execute; PCR[7] drifted and Secure Boot must be re-enabled."
        )
    elif legacy_unrevoked:
        lesson = "Legacy CA-2011 loader still boots cleanly under SecureBoot=1 until its Authenticode SHA-256 is added to `dbx` or CA-2011 is removed from `db`."
    elif guest_canary_vars:
        lesson = (
            "Volatile BS+RT variable FWLabCanary exists in guest efivarfs but NOT in offline OVMF_VARS.fd; "
            "offline SPI/flash inspection is required to catch firmware-level code injection."
        )
    elif esp_diff["changed_files"] and not truly_unsigned:
        lesson = "Signed alternate bootloader passed Secure Boot cleanly — only PCR[4] + ESP manifest monitoring catches authorized-key abuse or rollback."
    elif vars_diff["dbx_hashes_added"] and not esp_diff["changed_files"] and not boot_blocked:
        lesson = (
            "dbx revocation is active and the modern CA-2023 ESP still boots cleanly with SecureBoot=1 "
            "— zero collateral outage."
        )
    elif vars_diff["cert_diff"]:
        lesson = "Unauthorized CA added to `db` keeps SecureBoot=1 — monitoring PCR[7] + offline ESL/X.509 certificate diffs is mandatory."
    elif vars_diff["baseline_boot_info"] != vars_diff["current_boot_info"]:
        lesson = (
            "BootOrder/DriverOrder NVRAM configuration drifted while OVMF_CODE.fd and ESP stayed clean — "
            "only offline NVRAM inspection and PCR[1] catch boot-order persistence."
        )
    else:
        lesson = "Offline host manifest and guest telemetry agree with baseline."

    host_vs_guest = {
        "boot_blocked_by_secure_boot": boot_blocked,
        "offline_vars_changed": bool(vars_diff["added"] or vars_diff["removed"] or vars_diff["changed"]),
        "boot_counter_mtc_changed": bool(vars_diff.get("boot_counter_changed")),
        "guest_new_efivars": new_guest_vars,
        "guest_canary_value": cur_guest.get("efivars_decoded", {}).get("FWLabCanary"),
        "secure_boot_guest": cur_guest.get("efivars_decoded", {}).get("SecureBoot"),
        "secure_boot_enable_offline": vars_diff["current_sb_enable"],
        "setup_mode_guest": cur_guest.get("efivars_decoded", {}).get("SetupMode"),
        "pcr_replay_mismatches": replay_mismatches,
        "missing_eventlog": missing_eventlog,
        "missing_pcr_indices": missing_pcr_indices,
        "tpm_quote_verified": tpm_quote_verified,
        "tpm_quote_nonce": quote_nonce if tpm_quote_verified is not None else "",
        "tpm_quote_detail": tpm_quote_detail,
        "lesson": lesson,
    }

    return {
        "scenario_id": cur_meta.get("scenario_id"),
        "scenario_name": cur_meta.get("scenario_name"),
        "alert_count": len(alerts),
        "alerts": alerts,
        "remediations": remediations,
        "images_match_baseline": {
            k: cur_manifest["images"][k] == base_manifest["images"][k]
            for k in ("OVMF_CODE.fd", "OVMF_VARS.fd", "esp.img")
        },
        "code_diff": code_diff,
        "vars_diff": vars_diff,
        "esp_diff": esp_diff,
        "tpm_diff": tpm_diff,
        "pcr_baseline_sha256": {str(i): base_pcrs.get(str(i), "") for i in range(8)},
        "pcr_current_sha256": {str(i): cur_pcrs.get(str(i), "") for i in range(8)},
        "debugcon_canary_lines": canary_debug_lines,
        "host_vs_guest": host_vs_guest,
    }


def render_markdown(report: dict[str, Any]) -> str:
    hvg = report["host_vs_guest"]
    lines = [
        f"# FWLab Detection Report — {report['scenario_id']}: {report['scenario_name']}",
        "",
        f"- **Alerts triggered:** `{report['alert_count']}`",
        f"- **Boot blocked by Secure Boot:** `{hvg['boot_blocked_by_secure_boot']}`",
        f"- **Secure Boot:** offline `SecureBootEnable={hvg['secure_boot_enable_offline']}`, guest `SecureBoot={hvg['secure_boot_guest']}` (SetupMode=`{hvg['setup_mode_guest']}`)",
        f"- **PCR[0..7] replay mismatches (event log vs guest TPM):** `{hvg['pcr_replay_mismatches']}`",
        f"- **TPM2 quote verified (AK + nonce):** `{hvg.get('tpm_quote_verified')}`" + (f" ({hvg['tpm_quote_detail']})" if hvg.get("tpm_quote_detail") else ""),
        f"- **Image hashes match baseline:** `{report['images_match_baseline']}`",
        "",
        "## Alerts",
    ]
    if not report["alerts"]:
        lines.append("- None (clean — matches baseline).")
    else:
        for a in report["alerts"]:
            lines.append(f"- **[{a['severity'].upper()}] `{a['id']}`** ({a['source']}): {a['detail']}")

    lines.extend(["", "## Offline Firmware Manifest Diff (`UEFIExtract`, executable FFS only)"])
    cd = report["code_diff"]
    lines.append(f"- Modules: baseline `{cd['baseline_count']}` -> current `{cd['current_count']}` (added=`{len(cd['added'])}`, removed=`{len(cd['removed'])}`, modified=`{len(cd['changed'])}`)")
    for m in cd["added"]:
        lines.append(f"  - ADDED: `{m['name'] or 'unnamed'}` GUID=`{m['guid']}` subtype=`{m['subtype']}` size=`{m['size']}` crc32=`{m['crc32']}`")
    for m in cd["removed"]:
        lines.append(f"  - REMOVED: `{m['name'] or 'unnamed'}` GUID=`{m['guid']}`")
    for m in cd["changed"][:10]:
        lines.append(f"  - MODIFIED: `{m['current']['name'] or 'unnamed'}` GUID=`{m['current']['guid']}` crc32 `{m['baseline']['crc32']}` -> `{m['current']['crc32']}`")

    vd = report["vars_diff"]
    if vd["added"] or vd["removed"] or vd["changed"] or vd["cert_diff"] or vd["dbx_hashes_added"] or vd["dbx_hashes_removed"]:
        lines.extend(["", "## Offline NVRAM, X.509 SigDB & dbx Diff (`virt-fw-vars`)"])
        for v in vd["added"]:
            lines.append(f"- VAR ADDED: `{v['name']}` ({v['size']}B)")
        for v in vd["removed"]:
            lines.append(f"- VAR REMOVED: `{v['name']}` ({v['size']}B)")
        for v in vd["changed"]:
            lines.append(f"- VAR CHANGED: `{v['current']['name']}` ({v['baseline']['size']}B -> {v['current']['size']}B)")
        for db_name, cdiff in vd["cert_diff"].items():
            for c in cdiff["added"]:
                lines.append(f"- CERT ADDED to `{db_name}`: `{c['subject']}` sha256=`{c['sha256']}`")
            for c in cdiff["removed"]:
                lines.append(f"- CERT REMOVED from `{db_name}`: `{c['subject']}` sha256=`{c['sha256']}`")
        for dh in vd["dbx_hashes_added"]:
            lines.append(f"- DBX HASH ADDED: `{dh}`")
        for dh in vd["dbx_hashes_removed"]:
            lines.append(f"- DBX HASH REMOVED: `{dh}`")
        if vd.get("dbx_placeholder_count"):
            lines.append(
                f"- *(Info: `{vd['dbx_placeholder_count']}` empty SHA-256 placeholder `e3b0c442...` inserted by `virt-fw-vars` excluded from revocation count.)*"
            )
        if vd.get("boot_counter_changed"):
            lines.append("- *(Info: `MTC` MonotonicCounter incremented — expected boot counter, excluded from security alerts.)*")

    ed = report["esp_diff"]
    if ed["changed_files"] or ed["invalid_signatures"]:
        lines.extend(["", "## Offline ESP Diff (`mtools` + `sbverify` + Authenticode)"])
        for f in ed["changed_files"]:
            cinfo = f["current"]
            signers = ", ".join(s.get("subject", "") for s in (cinfo.get("signers") or [])) or "unsigned"
            lines.append(
                f"- FILE CHANGED: `{f['path']}` auth_sha256=`{str(cinfo.get('authenticode_sha256',''))[:16]}...` "
                f"signer=`{signers}`"
            )
        untrusted_paths = {u["path"] for u in ed.get("untrusted_or_unsigned", [])}
        for u in ed.get("untrusted_or_unsigned", []):
            lines.append(f"- SIGNATURE INVALID/UNTRUSTED: `{u['path']}` ({u['detail']})")
        for inv in ed["invalid_signatures"]:
            if inv["path"] not in untrusted_paths:
                lines.append(
                    f"- *(Info: `{inv['path']}` did not match primary `db.crt` alone, "
                    "but is signed by another certificate enrolled in `db`.)*"
                )

    lines.extend(["", "## TPM 2.0 PCR SHA-256 Diff (Measured From Real Event Log)"])
    if report["tpm_diff"].get("note"):
        lines.append(f"- {report['tpm_diff']['note']}")
    elif not report["tpm_diff"]["changed_pcrs"]:
        lines.append("- All PCRs 0..23 match baseline.")
    else:
        for cp in report["tpm_diff"]["changed_pcrs"]:
            lines.append(f"### PCR {cp['pcr_index']}")
            lines.append(f"- Baseline: `{cp['baseline']}`")
            lines.append(f"- Current:  `{cp['current']}`")
            lines.append(f"- Events on PCR {cp['pcr_index']}: baseline `{cp['baseline_event_count']}` -> current `{cp['current_event_count']}`")
            for ev in cp["current_diff_events"][:6]:
                lines.append(f"  - Cur Event #{ev['event_num']} `{ev['event_type']}` digest=`{ev['sha256'][:16]}...`")

    lines.extend(
        [
            "",
            "## Host-Offline vs Guest-OS Telemetry",
            f"- Offline `OVMF_VARS.fd` changed (excl. MTC): `{hvg['offline_vars_changed']}`",
            f"- New guest `efivarfs` entries: `{hvg['guest_new_efivars']}`",
            f"- Guest `FWLabCanary` value: `{hvg['guest_canary_value']}`",
            f"- Takeaway: {hvg['lesson']}",
        ]
    )

    if report["remediations"]:
        lines.extend(["", "## Remediation & Re-Verification"])
        for r in report["remediations"]:
            lines.append(f"- **`{r['alert_id']}`:** {r['action']}")

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="FWLab detector & baseline tool")
    parser.add_argument("--capture-baseline", action="store_true")
    parser.add_argument("--active-dir", type=Path, default=ACTIVE_DIR)
    parser.add_argument("--baseline-dir", type=Path, default=BASELINE_DIR)
    parser.add_argument("--fail-on-alerts", action="store_true")
    parser.add_argument("--require-alerts", action="store_true")
    args = parser.parse_args()

    active_dir = args.active_dir.resolve()
    baseline_dir = args.baseline_dir.resolve()

    if args.capture_baseline:
        hashes = capture_baseline(active_dir, baseline_dir)
        print(
            f"[fwlab-detect] Baseline captured: modules={hashes['module_count']} "
            f"vars={hashes['variable_count']} SecureBoot={hashes['secure_boot']} "
            f"SetupMode={hashes['setup_mode']} replay_mismatches={hashes['pcr_replay_mismatches_vs_guest']}"
        )
        for i in range(8):
            print(f"  PCR[{i}] = {hashes['pcr_sha256_replayed'][str(i)]}")
        return 0

    report = detect_against_baseline(active_dir, baseline_dir)
    (active_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md = render_markdown(report)
    (active_dir / "report.md").write_text(md, encoding="utf-8")
    print(md)

    if args.fail_on_alerts and report["alert_count"] > 0:
        return 2
    if args.require_alerts and report["alert_count"] == 0:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
