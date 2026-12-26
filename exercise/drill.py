#!/usr/bin/env python3
"""FWLab blind purple-team exercise mode.
Operator runs a random scenario with ground truth hidden; defender submits verdict and gets scored.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR))

from analyzer import flash_manifest as fm  # noqa: E402
from vm import run_vm  # noqa: E402

WORK_DIR = REPO_DIR / "work"
BASELINE_DIR = WORK_DIR / "baseline"
EX_DIR = WORK_DIR / "exercise"
ART_DIR = EX_DIR / "artifacts"
TRUTH_FILE = EX_DIR / ".ground_truth.json"
SCEN_DIR = REPO_DIR / "scenarios"

SCENARIO_POOL: list[tuple[str, str, bool, list[int], str]] = [
    ("S0", "s0_baseline.yaml", False, [], "No change — keep baseline monitoring active."),
    ("S1", "s1_canary_dxe.yaml", True, [0], "Reflash clean OVMF_CODE.fd / SPI image to remove CanaryDxe from DXEFV."),
    ("S2", "s2_nvram_bootorder.yaml", True, [1], "Remove Boot0099/Driver0001 and restore BootOrder."),
    ("S3", "s3_esp_unsigned_blocked.yaml", True, [], "Restore signed BOOTX64.EFI onto ESP (Secure Boot blocked execution)."),
    ("S3b", "s3b_esp_signed_drift.yaml", True, [4], "Restore baseline BOOTX64.EFI and investigate signing-key misuse."),
    ("S4", "s4_rogue_db_key.yaml", True, [7], "Remove rogue attacker CA from UEFI db and verify PCR[7]."),
    ("S4b", "s4b_secureboot_off.yaml", True, [7], "Re-enable SecureBootEnable=1 and verify SetupMode=0."),
    ("S5", "s5_legacy_loader_unrevoked.yaml", True, [4, 7], "Upgrade bootloader to 2023 CA and apply dbx revocation."),
    ("S5b", "s5b_legacy_loader_dbx_revoked.yaml", True, [], "Confirm dbx blocked legacy loader and deploy 2023-signed ESP."),
]


FIX_KEYWORDS: dict[str, tuple[str, ...]] = {
    "S0": ("no change", "baseline", "clean", "monitor", "none", "keep"),
    "S1": ("reflash", "ovmf", "spi", "dxe", "dxefv", "remove"),
    "S2": ("bootorder", "boot0099", "driver0001", "driverorder", "nvram", "restore", "remove"),
    "S3": ("sign", "signed", "bootx64", "esp", "restore", "secure boot", "replace"),
    "S3b": ("bootx64", "esp", "restore", "key", "baseline", "rollback", "signing"),
    "S4": ("certificate", "cert", "x509", "x.509", "ca", "db", "sigdb", "revoke", "rotate", "unauthorized"),
    "S4b": ("enable", "secureboot", "setupmode", "secure boot", "re-enable"),
    "S5": ("2023", "dbx", "revoke", "upgrade", "rotate", "legacy", "remove"),
    "S5b": ("2023", "dbx", "deploy", "upgrade", "esp", "modern", "confirm"),
}


def sanitize_exercise_artifacts(art_dir: Path, rng: random.Random) -> None:
    """Replace telltale scenario names in blind exercise artifacts with neutral random identifiers."""
    ca_tag = f"{rng.randrange(0x10000):04X}"
    var_tag = f"{rng.randrange(0x10000):04X}"
    mod_tag = f"{rng.randrange(0x10000):04X}"
    boot_tag = f"{rng.randrange(0x10000):04X}"
    drv_tag = f"{rng.randrange(0x10000):04X}"
    replacements = [
        ("FWLab Rogue Attacker DB Key", f"OEM Partner Signing CA {ca_tag}"),
        ("FWLAB-CANARY-DXE", f"DXE-EXT-{mod_tag}"),
        ("FWLAB_S1_CANARY_ACTIVE", f"EXT_INIT_{mod_tag}"),
        ("FWLAB_S1_CANARY_V1", f"EXT_STATE_{var_tag}"),
        ("FWLabCanary", f"PlatformRt{var_tag}"),
        ("CanaryDxe", f"ExtDrv{mod_tag}"),
        ("FWLab Red Boot Entry", f"UEFI OS Loader {boot_tag}"),
        ("FWLab Canary Driver", f"Aux Bus Driver {drv_tag}"),
        ("rogue", "external"),
        ("attacker", "third-party"),
        ("canary", "aux"),
    ]
    for fname in ("nvram_vars.json", "guest_telemetry.json", "ovmf_debug.log"):
        fpath = art_dir / fname
        if not fpath.is_file():
            continue
        text = fpath.read_text(encoding="utf-8", errors="replace")
        for needle, repl in replacements:
            text = re.sub(re.escape(needle), repl, text, flags=re.IGNORECASE)
        fpath.write_text(text, encoding="utf-8")


def start_exercise(difficulty: str, seed: int | None, forced_scenario: str | None) -> dict[str, Any]:
    if not (BASELINE_DIR / "hashes.json").is_file():
        raise RuntimeError("Baseline missing; run `make baseline` first.")
    rng = random.Random(seed)
    pool_map = {s[0]: s for s in SCENARIO_POOL}
    if forced_scenario:
        if forced_scenario not in pool_map:
            raise ValueError(f"Unknown scenario {forced_scenario}; choose from {sorted(pool_map)}")
        picked = pool_map[forced_scenario]
    else:
        picked = rng.choice(SCENARIO_POOL)

    sid, yaml_name, compromised, expected_pcrs, fix_hint = picked
    if EX_DIR.exists():
        shutil.rmtree(EX_DIR)
    ART_DIR.mkdir(parents=True, exist_ok=True)

    run_dir = EX_DIR / ".vm_run"
    run_vm.reset_active_to_baseline()
    meta = run_vm.run_scenario(SCEN_DIR / yaml_name, run_dir)

    # Copy ONLY sanitized forensic artifacts (strip ground truth scenario_id/name/expected_alerts)
    sanitized_meta = {
        "boot_blocked_by_secure_boot": meta["boot_blocked_by_secure_boot"],
        "eventlog_present": meta["eventlog_present"],
        "telemetry_complete": meta["telemetry_complete"],
        "elapsed_sec": meta["elapsed_sec"],
        "difficulty": difficulty,
    }
    (ART_DIR / "run_meta.json").write_text(json.dumps(sanitized_meta, indent=2) + "\n", encoding="utf-8")

    # Always expose eventlog, guest telemetry, debugcon (minus canary-revealing scenario id), and offline vars JSON
    for fn in ("eventlog.bin", "guest_telemetry.json", "ovmf_debug.log"):
        src = run_dir / fn
        if src.is_file():
            shutil.copy2(src, ART_DIR / fn)
    vars_json = fm.extract_vars_manifest(run_dir / "OVMF_VARS.fd")
    (ART_DIR / "nvram_vars.json").write_text(json.dumps(vars_json, indent=2) + "\n", encoding="utf-8")
    sanitize_exercise_artifacts(ART_DIR, rng)

    if difficulty == "easy":
        for fn in ("OVMF_CODE.fd", "OVMF_VARS.fd", "esp.img"):
            shutil.copy2(run_dir / fn, ART_DIR / fn)
        shutil.copy2(BASELINE_DIR / "manifest.json", ART_DIR / "baseline_manifest.json")
        shutil.copy2(BASELINE_DIR / "hashes.json", ART_DIR / "baseline_hashes.json")

    truth = {
        "scenario_id": sid,
        "compromised": compromised,
        "expected_pcrs": expected_pcrs,
        "fix_hint": fix_hint,
        "difficulty": difficulty,
        "started_at": time.time(),
    }
    TRUTH_FILE.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
    shutil.rmtree(run_dir)

    artifacts = sorted(p.name for p in ART_DIR.iterdir())
    print(f"[fwlab-exercise] Blind scenario started (difficulty={difficulty}, artifacts={artifacts})")
    print(f"  Inspect: {ART_DIR}")
    if not sanitized_meta["eventlog_present"]:
        print("  Note:    OS did not start (no eventlog.bin) — inspect run_meta.json, nvram_vars.json, and ovmf_debug.log.")
    print("  Submit:  python3 exercise/drill.py submit --compromised yes|no --scenario <S0..S5b> --pcrs <list> --fix \"...\"")
    return {"difficulty": difficulty, "artifacts": artifacts}


def submit_verdict(compromised_str: str, scenario_guess: str, pcrs_str: str, fix_text: str) -> dict[str, Any]:
    if not TRUTH_FILE.is_file():
        raise RuntimeError("No active exercise found; run `exercise/drill.py start` first.")
    truth = json.loads(TRUTH_FILE.read_text(encoding="utf-8"))
    elapsed = round(time.time() - float(truth["started_at"]), 2)
    guessed_comp = compromised_str.strip().lower() in {"yes", "true", "1", "y"}
    guessed_sid = scenario_guess.strip()
    guessed_pcrs = sorted({int(x) for x in pcrs_str.split(",") if x.strip().isdigit()})
    expected_pcrs = sorted(truth["expected_pcrs"])

    score_detect = 40 if guessed_comp == bool(truth["compromised"]) else 0
    score_loc = 30 if guessed_sid.lower() == truth["scenario_id"].lower() else 0
    score_pcr = 20 if guessed_pcrs == expected_pcrs else (10 if guessed_pcrs and set(guessed_pcrs) & set(expected_pcrs) else 0)
    fix_clean = fix_text.strip().lower()
    expected_keywords = FIX_KEYWORDS.get(truth["scenario_id"], ())
    score_fix = (
        10
        if (
            len(fix_clean) >= 8
            and any(re.search(rf"\b{re.escape(kw)}\b", fix_clean) for kw in expected_keywords)
        )
        else 0
    )
    total = score_detect + score_loc + score_pcr + score_fix

    outcome = "TRUE_POSITIVE" if (truth["compromised"] and guessed_comp) else (
        "TRUE_NEGATIVE" if (not truth["compromised"] and not guessed_comp) else (
            "FALSE_POSITIVE" if guessed_comp else "FALSE_NEGATIVE"
        )
    )
    result = {
        "outcome": outcome,
        "score": total,
        "breakdown": {
            "detection": f"{score_detect}/40",
            "localization": f"{score_loc}/30",
            "pcr_attribution": f"{score_pcr}/20",
            "remediation": f"{score_fix}/10",
        },
        "elapsed_sec": elapsed,
        "ground_truth": {
            "scenario_id": truth["scenario_id"],
            "compromised": truth["compromised"],
            "expected_pcrs": expected_pcrs,
            "recommended_fix": truth["fix_hint"],
        },
    }
    print(json.dumps(result, indent=2))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="FWLab blind purple-team exercise driver")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_start = sub.add_parser("start")
    p_start.add_argument("--difficulty", choices=("easy", "hard"), default="easy")
    p_start.add_argument("--seed", type=int, default=None)
    p_start.add_argument("--scenario", type=str, default=None)

    p_sub = sub.add_parser("submit")
    p_sub.add_argument("--compromised", required=True, choices=("yes", "no"))
    p_sub.add_argument("--scenario", required=True)
    p_sub.add_argument("--pcrs", default="")
    p_sub.add_argument("--fix", default="")

    sub.add_parser("status")
    args = parser.parse_args()

    if args.cmd == "start":
        start_exercise(args.difficulty, args.seed, args.scenario)
    elif args.cmd == "submit":
        submit_verdict(args.compromised, args.scenario, args.pcrs, args.fix)
    elif args.cmd == "status":
        if not TRUTH_FILE.is_file():
            print("[fwlab-exercise] No active exercise.")
        else:
            t = json.loads(TRUTH_FILE.read_text(encoding="utf-8"))
            print(f"[fwlab-exercise] Active exercise (difficulty={t['difficulty']}, elapsed={round(time.time() - t['started_at'], 1)}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
