#!/usr/bin/env python3
"""FWLab Stage 1 detection, baseline capture, and Host-vs-Guest trust comparison engine."""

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


def capture_baseline(active_dir: Path, baseline_dir: Path) -> dict[str, Any]:
    """Freeze a clean S0 run into work/baseline/ with hashes, UEFI manifest, and TPM event log."""
    if baseline_dir.exists():
        shutil.rmtree(baseline_dir)
    baseline_dir.mkdir(parents=True, exist_ok=True)
    for name in ("OVMF_CODE.fd", "OVMF_VARS.fd", "esp.img", "eventlog.bin", "guest_telemetry.json", "ovmf_debug.log", "guest_console.log", "run_meta.json"):
        src = active_dir / name
        if src.is_file():
            shutil.copy2(src, baseline_dir / name)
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
    """Compare active run against frozen baseline using both offline host and guest telemetry."""
    base_manifest = json.loads((baseline_dir / "manifest.json").read_text(encoding="utf-8"))
    base_events = json.loads((baseline_dir / "eventlog.json").read_text(encoding="utf-8"))
    base_guest = json.loads((baseline_dir / "guest_telemetry.json").read_text(encoding="utf-8"))
    base_hashes = json.loads((baseline_dir / "hashes.json").read_text(encoding="utf-8"))

    cur_manifest = fm.build_offline_manifest(active_dir)
    cur_events = ta.parse_eventlog(active_dir / "eventlog.bin")
    cur_guest = json.loads((active_dir / "guest_telemetry.json").read_text(encoding="utf-8"))
    cur_meta = json.loads((active_dir / "run_meta.json").read_text(encoding="utf-8"))

    base_pcrs = base_hashes["pcr_sha256_replayed"]
    cur_pcrs = ta.replay_pcrs_sha256(cur_events)
    replay_mismatches = ta.verify_replay_matches_guest(cur_pcrs, cur_guest.get("pcr_sha256", {}))

    code_diff = fm.diff_code_manifests(base_manifest["code"], cur_manifest["code"])
    vars_diff = fm.diff_vars_manifests(base_manifest["vars"], cur_manifest["vars"])
    tpm_diff = ta.diff_eventlogs_and_pcrs(base_events, cur_events, base_pcrs, cur_pcrs)

    debug_text = (active_dir / "ovmf_debug.log").read_text(encoding="utf-8", errors="replace") if (active_dir / "ovmf_debug.log").is_file() else ""
    canary_debug_lines = [ln.strip() for ln in debug_text.splitlines() if CANARY_MARKER in ln or "[FWLAB-CANARY-DXE]" in ln]

    guest_canary_vars = [v for v in cur_guest.get("efivar_list", []) if v.startswith(CANARY_VAR_PREFIX)]
    base_canary_vars = [v for v in base_guest.get("efivar_list", []) if v.startswith(CANARY_VAR_PREFIX)]
    new_guest_vars = sorted(set(cur_guest.get("efivar_list", [])) - set(base_guest.get("efivar_list", [])))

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
                "detail": "ESP image SHA-256 changed vs baseline",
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
                "detail": f"Offline NVRAM diff: +{len(vars_diff['added'])} -{len(vars_diff['removed'])} ~{len(vars_diff['changed'])}",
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

    host_vs_guest = {
        "offline_vars_changed": bool(vars_diff["added"] or vars_diff["removed"] or vars_diff["changed"]),
        "guest_new_efivars": new_guest_vars,
        "guest_canary_value": cur_guest.get("efivars_decoded", {}).get("FWLabCanary"),
        "secure_boot_guest": cur_guest.get("efivars_decoded", {}).get("SecureBoot"),
        "setup_mode_guest": cur_guest.get("efivars_decoded", {}).get("SetupMode"),
        "pcr_replay_mismatches": replay_mismatches,
        "lesson": (
            "Volatile BS+RT variable FWLabCanary exists in guest efivarfs but NOT in offline OVMF_VARS.fd; "
            "offline SPI/flash inspection is required to catch firmware-level code injection."
            if guest_canary_vars
            else "Offline host manifest and guest telemetry agree with baseline."
        ),
    }

    report = {
        "scenario_id": cur_meta.get("scenario_id"),
        "scenario_name": cur_meta.get("scenario_name"),
        "alert_count": len(alerts),
        "alerts": alerts,
        "images_match_baseline": {
            k: cur_manifest["images"][k] == base_manifest["images"][k]
            for k in ("OVMF_CODE.fd", "OVMF_VARS.fd", "esp.img")
        },
        "code_diff": code_diff,
        "vars_diff": vars_diff,
        "tpm_diff": tpm_diff,
        "pcr_baseline_sha256": {str(i): base_pcrs.get(str(i), "") for i in range(8)},
        "pcr_current_sha256": {str(i): cur_pcrs.get(str(i), "") for i in range(8)},
        "debugcon_canary_lines": canary_debug_lines,
        "host_vs_guest": host_vs_guest,
    }
    return report


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# FWLab Detection Report — {report['scenario_id']}: {report['scenario_name']}",
        "",
        f"- **Alerts triggered:** `{report['alert_count']}`",
        f"- **Secure Boot (guest):** `{report['host_vs_guest']['secure_boot_guest']}` (SetupMode=`{report['host_vs_guest']['setup_mode_guest']}`)",
        f"- **PCR replay mismatches (event log vs guest TPM):** `{report['host_vs_guest']['pcr_replay_mismatches']}`",
        f"- **Image hashes match baseline:** `{report['images_match_baseline']}`",
        "",
        "## Alerts",
    ]
    if not report["alerts"]:
        lines.append("- None (clean — matches baseline).")
    else:
        for a in report["alerts"]:
            lines.append(f"- **[{a['severity'].upper()}] `{a['id']}`** ({a['source']}): {a['detail']}")

    lines.extend(["", "## Offline Firmware Manifest Diff (`UEFIExtract`)"])
    cd = report["code_diff"]
    lines.append(f"- Modules: baseline `{cd['baseline_count']}` -> current `{cd['current_count']}`")
    for m in cd["added"]:
        lines.append(f"  - ADDED: `{m['name'] or 'unnamed'}` GUID=`{m['guid']}` subtype=`{m['subtype']}` size=`{m['size']}` crc32=`{m['crc32']}`")
    for m in cd["removed"]:
        lines.append(f"  - REMOVED: `{m['name'] or 'unnamed'}` GUID=`{m['guid']}`")
    for m in cd["changed"]:
        lines.append(f"  - MODIFIED: `{m['current']['name'] or 'unnamed'}` GUID=`{m['current']['guid']}` crc32 `{m['baseline']['crc32']}` -> `{m['current']['crc32']}`")

    lines.extend(["", "## TPM 2.0 PCR SHA-256 Diff (Measured From Real Event Log)"])
    if not report["tpm_diff"]["changed_pcrs"]:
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
            f"- Offline `OVMF_VARS.fd` changed: `{report['host_vs_guest']['offline_vars_changed']}`",
            f"- New guest `efivarfs` entries: `{report['host_vs_guest']['guest_new_efivars']}`",
            f"- Guest `FWLabCanary` value: `{report['host_vs_guest']['guest_canary_value']}`",
            f"- Takeaway: {report['host_vs_guest']['lesson']}",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="FWLab Stage 1 detector & baseline tool")
    parser.add_argument("--capture-baseline", action="store_true")
    parser.add_argument("--active-dir", type=Path, default=ACTIVE_DIR)
    parser.add_argument("--baseline-dir", type=Path, default=BASELINE_DIR)
    parser.add_argument("--fail-on-alerts", action="store_true")
    parser.add_argument("--require-alerts", action="store_true")
    args = parser.parse_args()

    if args.capture_baseline:
        hashes = capture_baseline(args.active_dir.resolve(), args.baseline_dir.resolve())
        print(
            f"[fwlab-detect] Baseline captured: modules={hashes['module_count']} "
            f"vars={hashes['variable_count']} SecureBoot={hashes['secure_boot']} "
            f"SetupMode={hashes['setup_mode']} replay_mismatches={hashes['pcr_replay_mismatches_vs_guest']}"
        )
        for i in range(8):
            print(f"  PCR[{i}] = {hashes['pcr_sha256_replayed'][str(i)]}")
        return 0

    report = detect_against_baseline(args.active_dir.resolve(), args.baseline_dir.resolve())
    (args.active_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md = render_markdown(report)
    (args.active_dir / "report.md").write_text(md, encoding="utf-8")
    print(md)

    if args.fail_on_alerts and report["alert_count"] > 0:
        return 2
    if args.require_alerts and report["alert_count"] == 0:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
