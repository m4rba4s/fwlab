#!/usr/bin/env python3
"""FWLab Stage 1 verification suite:
1. S1 (CanaryDxe) is detected across host flash diff, PCR/event log, debugcon, and guest efivarfs.
2. reset restores OVMF_CODE.fd, OVMF_VARS.fd, and esp.img to exact baseline SHA-256 hashes.
3. 10 consecutive clean S0 boots produce ZERO alerts (0/10 false positives).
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
S0_YAML = REPO_DIR / "scenarios" / "s0_baseline.yaml"
S1_YAML = REPO_DIR / "scenarios" / "s1_canary_dxe.yaml"


def main() -> int:
    if not (BASELINE_DIR / "hashes.json").is_file():
        print("[fwlab-test] ERROR: baseline missing; run `make baseline` first.", file=sys.stderr)
        return 1

    base_hashes = json.loads((BASELINE_DIR / "hashes.json").read_text(encoding="utf-8"))
    print(f"[fwlab-test] Baseline SecureBoot={base_hashes['secure_boot']} SetupMode={base_hashes['setup_mode']}")
    if base_hashes["secure_boot"] != 1 or base_hashes["setup_mode"] != 0:
        print("[fwlab-test] ERROR: expected SecureBoot=1 and SetupMode=0 in baseline!", file=sys.stderr)
        return 1
    if base_hashes["pcr_replay_mismatches_vs_guest"]:
        print(f"[fwlab-test] ERROR: baseline PCR replay mismatch: {base_hashes['pcr_replay_mismatches_vs_guest']}", file=sys.stderr)
        return 1

    # 1. Verify S1 triggers all expected detections
    print("[fwlab-test] Running S1 (CanaryDxe)...")
    run_vm.run_scenario(S1_YAML, ACTIVE_DIR, timeout_sec=60)
    s1_rep = det.detect_against_baseline(ACTIVE_DIR, BASELINE_DIR)
    s1_ids = {a["id"] for a in s1_rep["alerts"]}
    required = {
        "flash_code_hash_changed",
        "flash_manifest_module_added",
        "tpm_pcr_changed",
        "debugcon_canary_marker",
        "guest_volatile_canary_var",
    }
    missing = required - s1_ids
    print(f"[fwlab-test] S1 alerts={sorted(s1_ids)} changed_pcrs={s1_rep['tpm_diff']['changed_pcr_indices']}")
    if missing:
        print(f"[fwlab-test] FAIL: S1 missing expected alerts: {sorted(missing)}", file=sys.stderr)
        return 1
    if s1_rep["host_vs_guest"]["pcr_replay_mismatches"]:
        print(f"[fwlab-test] FAIL: S1 PCR replay mismatch: {s1_rep['host_vs_guest']['pcr_replay_mismatches']}", file=sys.stderr)
        return 1
    if s1_rep["host_vs_guest"]["offline_vars_changed"]:
        print("[fwlab-test] FAIL: S1 unexpectedly mutated offline OVMF_VARS.fd!", file=sys.stderr)
        return 1

    # 2. Verify reset restores exact baseline SHA-256 hashes
    print("[fwlab-test] Testing reset to baseline hashes...")
    restored = run_vm.reset_active_to_baseline()
    assert restored == base_hashes["images"], "Restored hashes mismatch!"
    print("[fwlab-test] Reset SHA-256 verified OK.")

    # 3. Run 10 consecutive clean S0 boots and assert 0 false positives
    clean_runs = 10
    fp_count = 0
    for i in range(1, clean_runs + 1):
        run_vm.reset_active_to_baseline()
        meta = run_vm.run_scenario(S0_YAML, ACTIVE_DIR, timeout_sec=60)
        rep = det.detect_against_baseline(ACTIVE_DIR, BASELINE_DIR)
        status = "PASS (0 alerts)" if rep["alert_count"] == 0 else f"FP ({rep['alert_count']} alerts: {[a['id'] for a in rep['alerts']]})"
        print(f"[fwlab-test] Clean S0 run {i:2d}/{clean_runs} ({meta['elapsed_sec']}s): {status}")
        if rep["alert_count"] != 0:
            fp_count += 1

    if fp_count != 0:
        print(f"[fwlab-test] FAIL: {fp_count}/{clean_runs} clean S0 runs had false positives!", file=sys.stderr)
        return 1

    print(f"[fwlab-test] ALL STAGE 1 CHECKS PASSED: S1=100% TP, S0={clean_runs}/{clean_runs} clean (0 FP), reset=OK.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
