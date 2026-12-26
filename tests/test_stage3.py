#!/usr/bin/env python3
"""FWLab full Stage 1+2+3 (P2) verification suite:
- pe_authenticode_sha256 matches live TPM2 Event #27 PCR[4] digest bit-for-bit
- S1 (surgical FMMT CanaryDxe): +1/~0, PCR[0] DXEFV only, volatile guest var
- S2 (NVRAM BootOrder/Driver0001): offline NVRAM diff + PCR[1]
- S3 (unsigned ESP): blocked by Secure Boot + offline sbverify fail
- S3b (signed alternate ESP): boots cleanly + PCR[4]
- S4 (rogue db key): exact CN/SHA-256 diff, NO MTC alert noise, PCR[7]
- S4b (SecureBootEnable=0): offline + guest 0, PCR[7]
- S5 (legacy CA-2011 unrevoked): boots under SB=1, caught as legacy_signed_loader_unrevoked + PCR[4,7]
- S5b (dbx revocation applied): BLOCKED by OVMF dbx
- S5c (modern CA-2023 after dbx): boots cleanly with zero collateral outage
- audit_2023 dry-run: flags S5 WILL_BREAK_AFTER_2011_REMOVAL & S5b BLOCKED_BY_DBX
- exercise/drill.py: blind start (no ground truth leak) + scoring (100/100 & FP/FN catch)
- reset SHA-256 + 10 consecutive clean S0 boots (0/10 FP)
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR))

from analyzer import audit_2023  # noqa: E402
from analyzer import detect as det  # noqa: E402
from analyzer import pe_auth  # noqa: E402
from exercise import drill  # noqa: E402
from vm import run_vm  # noqa: E402

WORK_DIR = REPO_DIR / "work"
BASELINE_DIR = WORK_DIR / "baseline"
ACTIVE_DIR = WORK_DIR / "active"
SCEN_DIR = REPO_DIR / "scenarios"

EXPECTATIONS: list[tuple[str, str, set[str], set[int] | None]] = [
    ("S1", "s1_canary_dxe.yaml", {"flash_code_hash_changed", "flash_manifest_module_added", "tpm_pcr_changed", "debugcon_canary_marker", "guest_volatile_canary_var"}, {0}),
    ("S2", "s2_nvram_bootorder.yaml", {"flash_vars_hash_changed", "nvram_boot_config_changed", "tpm_pcr_changed"}, {1}),
    ("S3", "s3_esp_unsigned_blocked.yaml", {"esp_hash_changed", "esp_file_modified", "esp_signature_invalid", "secure_boot_blocked_execution"}, None),
    ("S3b", "s3b_esp_signed_drift.yaml", {"esp_hash_changed", "esp_file_modified", "tpm_pcr_changed"}, {4}),
    ("S4", "s4_rogue_db_key.yaml", {"flash_vars_hash_changed", "secure_boot_db_key_drift", "tpm_pcr_changed"}, {7}),
    ("S4b", "s4b_secureboot_off.yaml", {"flash_vars_hash_changed", "secure_boot_disabled", "tpm_pcr_changed"}, {7}),
    ("S5", "s5_legacy_loader_unrevoked.yaml", {"flash_vars_hash_changed", "secure_boot_db_key_drift", "esp_file_modified", "legacy_signed_loader_unrevoked", "tpm_pcr_changed"}, {4, 7}),
    ("S5b", "s5b_legacy_loader_dbx_revoked.yaml", {"flash_vars_hash_changed", "dbx_revocation_active", "esp_file_modified", "secure_boot_blocked_execution"}, None),
    ("S5c", "s5c_modern_2023_after_dbx.yaml", {"flash_vars_hash_changed", "dbx_revocation_active", "tpm_pcr_changed"}, {7}),
]


def main() -> int:
    base_hashes = json.loads((BASELINE_DIR / "hashes.json").read_text(encoding="utf-8"))
    if base_hashes["secure_boot"] != 1 or base_hashes["setup_mode"] != 0:
        print("[fwlab-test] FAIL: baseline must have SecureBoot=1 and SetupMode=0", file=sys.stderr)
        return 1

    # 0. Verify PE Authenticode SHA-256 matches live TPM2 Eventlog PCR[4] bit-for-bit
    events = json.loads((BASELINE_DIR / "eventlog.json").read_text(encoding="utf-8"))
    boot_ev = [e for e in events if e["event_type"] == "EV_EFI_BOOT_SERVICES_APPLICATION" and e["pcr_index"] == 4][0]
    auth_h = pe_auth.pe_authenticode_sha256((WORK_DIR / "guest" / "BOOTX64.EFI").read_bytes())
    if auth_h != boot_ev["sha256"]:
        print(f"[fwlab-test] FAIL: Authenticode mismatch {auth_h} != {boot_ev['sha256']}", file=sys.stderr)
        return 1
    print(f"[fwlab-test] PE Authenticode SHA-256 matches TPM2 PCR[4] Event #{boot_ev['event_num']} bit-for-bit.")

    # 1. Verify all 9 attack/defense scenarios
    for label, yaml_name, required_alerts, required_pcrs in EXPECTATIONS:
        run_vm.reset_active_to_baseline()
        meta = run_vm.run_scenario(SCEN_DIR / yaml_name, ACTIVE_DIR)
        rep = det.detect_against_baseline(ACTIVE_DIR, BASELINE_DIR)
        ids = {a["id"] for a in rep["alerts"]}
        changed_pcrs = set(rep["tpm_diff"].get("changed_pcr_indices", []))
        missing = required_alerts - ids
        print(
            f"[fwlab-test] {label:3s} ({meta['elapsed_sec']}s) "
            f"alerts={sorted(ids)} pcrs={sorted(changed_pcrs)} "
            f"mods=+{len(rep['code_diff']['added'])}/~{len(rep['code_diff']['changed'])}"
        )
        if missing:
            print(f"[fwlab-test] FAIL {label}: missing alerts {sorted(missing)}", file=sys.stderr)
            return 1
        if required_pcrs is not None and not required_pcrs.issubset(changed_pcrs):
            print(f"[fwlab-test] FAIL {label}: expected PCR(s) {sorted(required_pcrs)} in {sorted(changed_pcrs)}", file=sys.stderr)
            return 1
        if rep["host_vs_guest"]["pcr_replay_mismatches"]:
            print(f"[fwlab-test] FAIL {label}: PCR replay mismatch", file=sys.stderr)
            return 1
        if label not in {"S3", "S5b"} and rep["host_vs_guest"].get("tpm_quote_verified") is not True:
            print(
                f"[fwlab-test] FAIL {label}: TPM2 quote verification failed: {rep['host_vs_guest'].get('tpm_quote_detail')}",
                file=sys.stderr,
            )
            return 1
        if label == "S4":
            changed_names = [v["current"]["name"] for v in rep["vars_diff"]["changed"]]
            if "MTC" in changed_names:
                print("[fwlab-test] FAIL S4: MTC leaked into security vars_diff.changed!", file=sys.stderr)
                return 1
        if label == "S5" and "esp_signature_invalid" in ids:
            print("[fwlab-test] FAIL S5: legacy CA-2011 binary falsely flagged as unsigned!", file=sys.stderr)
            return 1
        if label == "S5c":
            lesson = rep["host_vs_guest"]["lesson"]
            if "CA-2023" not in lesson or "zero collateral outage" not in lesson:
                print(f"[fwlab-test] FAIL S5c: unexpected takeaway: {lesson}", file=sys.stderr)
                return 1
        if label == "S1":
            if len(rep["code_diff"]["added"]) != 1 or len(rep["code_diff"]["changed"]) != 0:
                print("[fwlab-test] FAIL S1: expected +1/~0 surgical diff", file=sys.stderr)
                return 1

    # 2. Verify CA-2011 -> CA-2023 dry-run auditor (incl. real vs empty-SHA256 dbx placeholder)
    aud_s5 = audit_2023.audit_migration(WORK_DIR / "scenarios" / "OVMF_VARS.s5.fd", WORK_DIR / "scenarios" / "esp.s5.img")
    aud_s5b = audit_2023.audit_migration(WORK_DIR / "scenarios" / "OVMF_VARS.s5b.fd", WORK_DIR / "scenarios" / "esp.s5.img")
    aud_s5c = audit_2023.audit_migration(WORK_DIR / "scenarios" / "OVMF_VARS.s5b.fd", WORK_DIR / "guest" / "esp.img")
    assert aud_s5["summary"]["will_break_after_2011_removal"] == 1 and not aud_s5["summary"]["ready_for_2023_only"]
    assert aud_s5["dbx_real_revocation_count"] == 0 and aud_s5["dbx_placeholder_count"] == 1
    assert aud_s5b["summary"]["blocked_by_dbx_now"] == 1
    assert aud_s5b["dbx_real_revocation_count"] == 1 and aud_s5b["dbx_placeholder_count"] == 1
    assert aud_s5c["summary"]["ready_for_2023_only"] is True
    print("[fwlab-test] audit_2023 dry-run verified OK (S5=will_break/0-real-dbx, S5b=blocked_by_dbx/1-real-dbx, S5c=ready).")

    # 3. Verify blind exercise mode (no ground truth leak + strict remediation scoring)
    drill.start_exercise("hard", seed=42, forced_scenario="S4")
    s_meta = json.loads((WORK_DIR / "exercise" / "artifacts" / "run_meta.json").read_text(encoding="utf-8"))
    assert "scenario_id" not in s_meta and "expected_alerts" not in s_meta, "Ground truth leaked in artifacts!"
    bad_grep = re.compile(r"rogue|attacker|canary|red boot entry", re.IGNORECASE)
    for art_file in (WORK_DIR / "exercise" / "artifacts").iterdir():
        if art_file.is_file() and art_file.suffix in {".json", ".log"}:
            m = bad_grep.search(art_file.read_text(encoding="utf-8", errors="replace"))
            assert m is None, f"Blind drill grep leak '{m.group(0)}' in {art_file.name}!"
    res_ok = drill.submit_verdict("yes", "S4", "7", "Remove unauthorized CA from db and verify PCR[7].")
    res_junk = drill.submit_verdict("yes", "S4", "7", "x")
    res_false = drill.submit_verdict("yes", "S4", "7", "scan because it looks weird")
    res_bad = drill.submit_verdict("no", "S0", "", "")
    assert res_ok["score"] == 100 and res_ok["outcome"] == "TRUE_POSITIVE"
    assert res_junk["score"] == 90 and res_junk["breakdown"]["remediation"] == "0/10"
    assert res_false["score"] == 90 and res_false["breakdown"]["remediation"] == "0/10"
    assert res_bad["score"] == 0 and res_bad["outcome"] == "FALSE_NEGATIVE"
    print("[fwlab-test] Blind exercise mode verified OK (no leak, 0 grep hits, 100/100 TP, junk/scan fix 0/10, 0/100 FN).")

    # 4. Reset SHA-256 + 10 clean S0 runs
    restored = run_vm.reset_active_to_baseline()
    assert restored == base_hashes["images"]
    print("[fwlab-test] Reset SHA-256 verified OK.")
    fp = 0
    for i in range(1, 11):
        run_vm.reset_active_to_baseline()
        meta = run_vm.run_scenario(SCEN_DIR / "s0_baseline.yaml", ACTIVE_DIR)
        rep = det.detect_against_baseline(ACTIVE_DIR, BASELINE_DIR)
        msg = "PASS (0 alerts)" if rep["alert_count"] == 0 else f"FP ({rep['alert_count']}: {[a['id'] for a in rep['alerts']]})"
        print(f"[fwlab-test] Clean S0 {i:2d}/10 ({meta['elapsed_sec']}s): {msg}")
        if rep["alert_count"] != 0 or rep["host_vs_guest"].get("tpm_quote_verified") is not True:
            fp += 1
    if fp:
        print(f"[fwlab-test] FAIL: {fp}/10 clean S0 runs had false positives!", file=sys.stderr)
        return 1

    print("[fwlab-test] ALL P2 CHECKS PASSED: S1..S5c=100% TP, audit-2023=OK, drill=OK, S0=10/10 (0 FP), reset=OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
