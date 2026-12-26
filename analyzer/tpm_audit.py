#!/usr/bin/env python3
"""TPM 2.0 event log parser, SHA-256 PCR replay verifier, and causal diff engine."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Any

import yaml


def parse_eventlog(eventlog_path: Path) -> list[dict[str, Any]]:
    """Invoke `tpm2_eventlog` and return normalized event records."""
    if not eventlog_path.is_file() or eventlog_path.stat().st_size == 0:
        raise RuntimeError(f"TPM2 event log missing or empty: {eventlog_path}")
    proc = subprocess.run(
        ["tpm2_eventlog", str(eventlog_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    doc = yaml.safe_load(proc.stdout) or {}
    events_raw = doc.get("events", [])
    events: list[dict[str, Any]] = []
    for ev in events_raw:
        digests = ev.get("Digests", []) or []
        sha256_digest = ""
        for d in digests:
            if str(d.get("AlgorithmId", "")).lower() == "sha256":
                sha256_digest = str(d.get("Digest", "")).lower()
                break
        events.append(
            {
                "event_num": int(ev.get("EventNum", len(events))),
                "pcr_index": int(ev.get("PCRIndex", -1)),
                "event_type": str(ev.get("EventType", "")),
                "sha256": sha256_digest,
                "event_size": int(ev.get("EventSize", 0) or 0),
                "event": ev.get("Event"),
            }
        )
    return events


def replay_pcrs_sha256(events: list[dict[str, Any]]) -> dict[str, str]:
    """Replay SHA-256 PCR bank extensions from the TCG2 event log."""
    bank = {str(i): bytes(32) for i in range(24)}
    for ev in events:
        idx = ev["pcr_index"]
        etype = ev["event_type"]
        dgst = ev["sha256"]
        if etype == "EV_NO_ACTION" or idx < 0 or idx > 23 or not dgst:
            continue
        raw = bytes.fromhex(dgst)
        if len(raw) != 32:
            continue
        bank[str(idx)] = hashlib.sha256(bank[str(idx)] + raw).digest()
    return {k: v.hex() for k, v in bank.items()}


def summarize_event(ev: dict[str, Any]) -> dict[str, Any]:
    return {
        "event_num": ev["event_num"],
        "pcr_index": ev["pcr_index"],
        "event_type": ev["event_type"],
        "sha256": ev["sha256"],
        "event_size": ev["event_size"],
        "event": ev["event"],
    }


def diff_eventlogs_and_pcrs(
    base_events: list[dict[str, Any]],
    cur_events: list[dict[str, Any]],
    base_pcrs: dict[str, str],
    cur_pcrs: dict[str, str],
) -> dict[str, Any]:
    """Compare PCR banks and pinpoint the exact TCG2 events explaining every changed PCR."""
    changed_pcrs: list[dict[str, Any]] = []
    for pcr_idx in range(24):
        k = str(pcr_idx)
        bv = base_pcrs.get(k, "")
        cv = cur_pcrs.get(k, "")
        if bv == cv:
            continue
        b_ev = [e for e in base_events if e["pcr_index"] == pcr_idx and e["event_type"] != "EV_NO_ACTION"]
        c_ev = [e for e in cur_events if e["pcr_index"] == pcr_idx and e["event_type"] != "EV_NO_ACTION"]
        b_digests = [(e["event_type"], e["sha256"]) for e in b_ev]
        c_digests = [(e["event_type"], e["sha256"]) for e in c_ev]
        added_or_changed = []
        removed_or_changed = []
        max_len = max(len(b_ev), len(c_ev))
        for i in range(max_len):
            be = b_ev[i] if i < len(b_ev) else None
            ce = c_ev[i] if i < len(c_ev) else None
            if be is not None and ce is not None:
                if be["event_type"] != ce["event_type"] or be["sha256"] != ce["sha256"]:
                    removed_or_changed.append(summarize_event(be))
                    added_or_changed.append(summarize_event(ce))
            elif ce is not None:
                added_or_changed.append(summarize_event(ce))
            elif be is not None:
                removed_or_changed.append(summarize_event(be))
        changed_pcrs.append(
            {
                "pcr_index": pcr_idx,
                "baseline": bv,
                "current": cv,
                "baseline_event_count": len(b_digests),
                "current_event_count": len(c_digests),
                "baseline_diff_events": removed_or_changed,
                "current_diff_events": added_or_changed,
            }
        )
    return {
        "changed_pcrs": changed_pcrs,
        "changed_pcr_indices": [x["pcr_index"] for x in changed_pcrs],
    }


def verify_replay_matches_guest(replayed: dict[str, str], guest_pcrs: dict[str, str]) -> list[int]:
    """Return list of firmware PCR indices (0..7) where eventlog replay diverges from guest TPM.
    Note: PCR 10 may be extended by Linux IMA at runtime and is outside the UEFI TCG2 BIOS event log.
    """
    mismatches = []
    for i in range(8):
        k = str(i)
        if k in guest_pcrs and replayed.get(k) != guest_pcrs.get(k):
            mismatches.append(i)
    return mismatches


def _normalize_pcr_hex(val: Any) -> str:
    if isinstance(val, int):
        return f"{val:064x}"
    s = str(val).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s.zfill(64)


def verify_tpm_quote(
    ak_pem: Path,
    msg_path: Path,
    sig_path: Path,
    pcr_path: Path,
    expected_nonce_hex: str,
    expected_pcrs: dict[str, str],
) -> dict[str, Any]:
    """Cryptographically verify a guest TPM2 quote against the host-pinned AK pubkey & nonce."""
    nonce = expected_nonce_hex.strip().lower()
    if not nonce:
        return {"ok": False, "detail": "missing expected attestation nonce", "quoted_pcrs": {}, "pcr_mismatches": []}
    for label, path in (("ak_pem", ak_pem), ("quote.msg", msg_path), ("quote.sig", sig_path), ("quote.pcr", pcr_path)):
        if not path.is_file() or path.stat().st_size == 0:
            return {"ok": False, "detail": f"missing or empty {label} ({path.name})", "quoted_pcrs": {}, "pcr_mismatches": []}

    proc = subprocess.run(
        [
            "tpm2_checkquote",
            "-u",
            str(ak_pem),
            "-m",
            str(msg_path),
            "-s",
            str(sig_path),
            "-f",
            str(pcr_path),
            "-g",
            "sha256",
            "-q",
            nonce,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        err = (proc.stderr + proc.stdout).strip().splitlines()
        return {
            "ok": False,
            "detail": err[0] if err else f"tpm2_checkquote exited rc={proc.returncode}",
            "quoted_pcrs": {},
            "pcr_mismatches": [],
        }

    doc = yaml.safe_load(proc.stdout) or {}
    sha_bank = (doc.get("pcrs") or {}).get("sha256") or {}
    quoted_pcrs = {str(int(k)): _normalize_pcr_hex(v) for k, v in sha_bank.items()}
    mismatches: list[int] = []
    missing: list[int] = []
    for i in range(8):
        k = str(i)
        if k not in quoted_pcrs:
            missing.append(i)
        elif expected_pcrs.get(k, "").lower() != quoted_pcrs[k]:
            mismatches.append(i)
    if missing:
        return {
            "ok": False,
            "detail": f"TPM quote missing SHA-256 PCR(s): {missing}",
            "quoted_pcrs": quoted_pcrs,
            "pcr_mismatches": mismatches,
        }
    if mismatches:
        return {
            "ok": False,
            "detail": f"TPM quote PCR(s) diverge from event log replay: {mismatches}",
            "quoted_pcrs": quoted_pcrs,
            "pcr_mismatches": mismatches,
        }
    return {
        "ok": True,
        "detail": "TPM2 quote signature, nonce, and PCR[0..7] verified against pinned AK",
        "quoted_pcrs": quoted_pcrs,
        "pcr_mismatches": [],
    }
