#!/usr/bin/env python3
"""FWLab Stage 1 + Stage 2 end-to-end verification suite:
- S1 (surgical FMMT CanaryDxe): +1 added, 0 modified, PCR[0] DXEFV only, volatile guest var
- S2 (NVRAM BootOrder & Driver####): offline NVRAM diff + PCR[1] drift
- S3 (unsigned ESP loader): blocked by OVMF Secure Boot + offline sbverify failure
- S3b (signed alternate ESP loader): boots under Secure Boot + PCR[4] drift
- S4 (rogue X.509 cert in db): exact cert Subject/SHA-256 diff + PCR[7] drift
- S4b (Secure Boot disabled): offline + guest SecureBoot=0 + PCR[7] drift
- reset: exact baseline SHA-256 restoration
- 10 consecutive clean S0 boots: ZERO false positives (0/10 FP)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR))

from analyzer import detect as det  # noqa: E402
from vm import run_vm  # noqa: E402

WORK_DIR = REPO_DIR / "work"
BASELINE_DIR = WORK_DIR / "baseline"
ACTIVE_DIR = WORK_DIR / "active"
SCEN_DIR = REPO_DIR / "scenarios"

EXPECTATIONS: list[tuple[str, str, set[str], set[int] | None]] = [
    (
        "S1",
        "s1_canary_dxe.yaml",
        {
            "flash_code_hash_changed",
            "flash_manifest_module_added",
            "tpm_pcr_changed",
            "debugcon_canary_marker",
            "guest_volatile_canary_var",
        },
        {0},
    ),
    (
        "S2",
        "s2_nvram_bootorder.yaml",
        {
            "flash_vars_hash_changed",
            "nvram_offline_diff",
            "nvram_boot_config_changed",
            "tpm_pcr_changed",
        },
        {1},
    ),
    (
        "S3",
        "s3_esp_unsigned_blocked.yaml",
        {
            "esp_hash_changed",
            "esp_file_modified",
            "esp_signature_invalid",
            "secure_boot_blocked_execution",
        },
        None,  # blocked before OS handoff
    ),
    (
        "S3b",
        "s3b_esp_signed_drift.yaml",
        {
            "esp_hash_changed",
            "esp_file_modified",
            "tpm_pcr_changed",
        },
        {4},
    ),
    (
        "S4",
        "s4_rogue_db_key.yaml",
        {
            "flash_vars_hash_changed",
            "nvram_offline_diff",
            "secure_boot_db_key_drift",
            "tpm_pcr_changed",
        },
        {7},
    ),
    (
        "S4b",
        "s4b_secureboot_off.yaml",
        {
            "flash_vars_hash_changed",
            "nvram_offline_diff",
            "secure_boot_disabled",
            "tpm_pcr_changed",
        },
        {7},
    ),
]


def main() -> int:
    base_hashes = json.loads((BASELINE_DIR / "hashes.json").read_text(encoding="utf-8"))
    if base_hashes["secure_boot"] != 1 or base_hashes["setup_mode"] != 0:
        print("[fwlab-test] FAIL: baseline must have SecureBoot=1 and SetupMode=0", file=sys.stderr)
        return 1
    if base_hashes["pcr_replay_mismatches_vs_guest"]:
        print(f"[fwlab-test] FAIL: baseline PCR replay mismatch: {base_hashes['pcr_replay_mismatches_vs_guest']}", file=sys.stderr)
        return 1

    # 1. Verify every attack scenario S1, S2, S3, S3b, S4, S4b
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
            print(f"[fwlab-test] FAIL {label}: PCR replay mismatch {rep['host_vs_guest']['pcr_replay_mismatches']}", file=sys.stderr)
            return 1
        if label == "S1":
            if len(rep["code_diff"]["added"]) != 1 or len(rep["code_diff"]["changed"]) != 0 or len(rep["code_diff"]["removed"]) != 0:
                print(f"[fwlab-test] FAIL S1: expected surgical +1/-0/~0 modules, got {rep['code_diff']}", file=sys.stderr)
                return 1
            if rep["host_vs_guest"]["offline_vars_changed"]:
                print("[fwlab-test] FAIL S1: offline OVMF_VARS.fd unexpectedly changed!", file=sys.stderr)
                return 1
            pcr0_diff = rep["tpm_diff"]["changed_pcrs"][0]["current_diff_events"]
            event_nums = [e["event_num"] for e in pcr0_diff]
            if event_nums != [3]:
                print(f"[fwlab-test] FAIL S1: expected ONLY DXEFV Event #3 to change in PCR[0], got events {event_nums}", file=sys.stderr)
                return 1
        if label == "S4":
            added_certs = rep["vars_diff"]["cert_diff"].get("db", {}).get("added", [])
            if not any("Rogue Attacker" in c.get("subject", "") for c in added_certs):
                print(f"[fwlab-test] FAIL S4: rogue cert CN not surfaced in cert_diff: {added_certs}", file=sys.stderr)
                return 1

    # 2. Verify reset restores exact baseline SHA-256 hashes
    restored = run_vm.reset_active_to_baseline()
    assert restored == base_hashes["images"], "Restored hashes mismatch!"
    print("[fwlab-test] Reset SHA-256 verified OK.")

    # 3. 10 consecutive clean S0 boots -> 0 false positives
    clean_runs = 10
    fp = 0
    for i in range(1, clean_runs + 1):
        run_vm.reset_active_to_baseline()
        meta = run_vm.run_scenario(SCEN_DIR / "s0_baseline.yaml", ACTIVE_DIR)
        rep = det.detect_against_baseline(ACTIVE_DIR, BASELINE_DIR)
        msg = "PASS (0 alerts)" if rep["alert_count"] == 0 else f"FP ({rep['alert_count']}: {[a['id'] for a in rep['alerts']]})"
        print(f"[fwlab-test] Clean S0 {i:2d}/{clean_runs} ({meta['elapsed_sec']}s): {msg}")
        if rep["alert_count"] != 0:
            fp += 1
    if fp:
        print(f"[fwlab-test] FAIL: {fp}/{clean_runs} clean runs produced false positives!", file=sys.stderr)
        return 1

    print(f"[fwlab-test] ALL STAGE 2 CHECKS PASSED: S1/S2/S3/S3b/S4/S4b=100% TP, S1=+1/~0 surgical, S0={clean_runs}/{clean_runs} clean (0 FP), reset=OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
