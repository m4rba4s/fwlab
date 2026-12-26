#!/usr/bin/env python3
"""Fast offline unit & negative tests for FWLab analyzers and exercise scoring.
Runs without QEMU, swtpm, or built firmware images (safe on a fresh clone).
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_DIR))

from analyzer import audit_2023  # noqa: E402
from analyzer import detect as det  # noqa: E402
from analyzer import flash_manifest as fm  # noqa: E402
from analyzer import pe_auth  # noqa: E402
from analyzer import tpm_audit as ta  # noqa: E402
from exercise import drill  # noqa: E402
from vm import run_vm  # noqa: E402


def _make_minimal_pe32plus() -> bytes:
    """Build a minimal valid PE32+ image for negative/boundary tests."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x020B)

    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x020B)  # PE32+
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", opt, 64, 0xDEADBEEF)  # CheckSum (excluded from Authenticode)
    struct.pack_into("<I", opt, 108, 16)  # NumberOfRvaAndSizes

    sec = bytearray(40)
    sec[0:5] = b".text"
    struct.pack_into("<II", sec, 16, 0x200, 0x200)  # SizeOfRawData, PointerToRawData

    header = dos + pe_sig + coff + opt + sec
    header_padded = header.ljust(0x200, b"\x00")
    body = b"\xC3" + b"\x90" * 0x1FF
    return bytes(header_padded + body)


class PeAuthTests(unittest.TestCase):
    def test_rejects_non_pe(self) -> None:
        with self.assertRaises(ValueError):
            pe_auth.pe_authenticode_sha256(b"not a PE file")
        with self.assertRaises(ValueError):
            pe_auth.pe_authenticode_sha256(b"MZ" + b"\x00" * 0x80)

    def test_rejects_truncated_optional_header(self) -> None:
        buf = bytearray(0x100)
        buf[0:2] = b"MZ"
        struct.pack_into("<I", buf, 0x3C, 0x40)
        buf[0x40:0x44] = b"PE\x00\x00"
        struct.pack_into("<H", buf, 0x44 + 16, 0xF00)
        with self.assertRaises(ValueError):
            pe_auth.pe_authenticode_sha256(bytes(buf))

    def test_checksum_excluded_from_authenticode_hash(self) -> None:
        pe1 = _make_minimal_pe32plus()
        pe2_buf = bytearray(pe1)
        checksum_off = 0x80 + 4 + 20 + 64
        struct.pack_into("<I", pe2_buf, checksum_off, 0x12345678)
        self.assertEqual(
            pe_auth.pe_authenticode_sha256(pe1),
            pe_auth.pe_authenticode_sha256(bytes(pe2_buf)),
        )
        self.assertEqual(pe_auth.extract_pe_signers(pe1), [])

    def test_section_change_alters_authenticode_hash(self) -> None:
        pe1 = _make_minimal_pe32plus()
        pe2_buf = bytearray(pe1)
        pe2_buf[0x200] ^= 0xFF
        self.assertNotEqual(
            pe_auth.pe_authenticode_sha256(pe1),
            pe_auth.pe_authenticode_sha256(bytes(pe2_buf)),
        )


class TpmAuditTests(unittest.TestCase):
    def test_replay_skips_ev_no_action_and_detects_tamper(self) -> None:
        d1 = hashlib.sha256(b"event-one").digest()
        d2 = hashlib.sha256(b"event-two").digest()
        events = [
            {"event_num": 0, "pcr_index": 0, "event_type": "EV_NO_ACTION", "sha256": d1.hex(), "event_size": 0, "event": None},
            {"event_num": 1, "pcr_index": 0, "event_type": "EV_S_CRTM_VERSION", "sha256": d1.hex(), "event_size": 2, "event": None},
            {"event_num": 2, "pcr_index": 0, "event_type": "EV_EFI_PLATFORM_FIRMWARE_BLOB", "sha256": d2.hex(), "event_size": 4, "event": None},
        ]
        replayed = ta.replay_pcrs_sha256(events)
        expected = hashlib.sha256(hashlib.sha256(bytes(32) + d1).digest() + d2).hexdigest()
        self.assertEqual(replayed["0"], expected)
        self.assertEqual(replayed["7"], bytes(32).hex())

        # Exact match for PCR 0..7; PCR 10 IMA drift ignored
        guest = {"0": expected, "10": "ff" * 32}
        self.assertEqual(ta.verify_replay_matches_guest(replayed, guest), [])

        # 1-bit tamper in PCR 0 is caught
        tampered = dict(replayed)
        tampered["0"] = ("0" if expected[0] != "0" else "1") + expected[1:]
        self.assertEqual(ta.verify_replay_matches_guest(replayed, tampered), [0])


class FlashManifestTests(unittest.TestCase):
    def test_mtc_excluded_and_empty_dbx_placeholder_filtered(self) -> None:
        base = {
            "variables": {
                "MTC-guid": {"name": "MTC", "guid": "guid", "size": 4, "sha256": "aaaa"},
            },
            "sigdbs": {"PK": [], "KEK": [], "db": [], "dbx": []},
            "dbx_sha256": [fm.EMPTY_SHA256],
            "secure_boot_enable": 1,
            "boot_info": {"BootOrder": ["0002"]},
        }
        cur_same = {
            "variables": {
                "MTC-guid": {"name": "MTC", "guid": "guid", "size": 4, "sha256": "bbbb"},
            },
            "sigdbs": {"PK": [], "KEK": [], "db": [], "dbx": []},
            "dbx_sha256": [fm.EMPTY_SHA256],
            "secure_boot_enable": 1,
            "boot_info": {"BootOrder": ["0002"]},
        }
        diff = fm.diff_vars_manifests(base, cur_same)
        self.assertEqual(diff["changed"], [])
        self.assertTrue(diff["boot_counter_changed"])
        self.assertEqual(diff["dbx_hashes_added"], [])
        self.assertEqual(diff["dbx_placeholder_count"], 1)

        real_hash = "11" * 32
        cur_rev = dict(cur_same, dbx_sha256=[real_hash, fm.EMPTY_SHA256], dbx_real_sha256=[real_hash], dbx_placeholder_count=1)
        diff2 = fm.diff_vars_manifests(base, cur_rev)
        self.assertEqual(diff2["dbx_hashes_added"], [real_hash])
        self.assertEqual(diff2["dbx_placeholder_count"], 1)


class Audit2023Tests(unittest.TestCase):
    def test_placeholder_excluded_and_untrusted_signer_flagged(self) -> None:
        modern_fp = "aa" * 32
        evil_fp = "bb" * 32
        legacy_fp = "cc" * 32
        vars_m = {
            "secure_boot_enable": 1,
            "sigdbs": {
                "KEK": [{"subject": "CN=FWLab KEK", "sha256": "dd" * 32}],
                "db": [
                    {"subject": "CN=FWLab Signature Database Key", "sha256": modern_fp},
                    {"subject": "CN=FWLab Legacy UEFI CA 2011", "sha256": legacy_fp},
                ],
            },
            "dbx_sha256": [fm.EMPTY_SHA256],
            "dbx_real_sha256": [],
            "dbx_placeholder_count": 1,
        }
        esp_evil = {
            "files": {
                "/EFI/BOOT/BOOTX64.EFI": {
                    "present": True,
                    "authenticode_sha256": "22" * 32,
                    "signers": [{"subject": "CN=Random External CA", "sha256": evil_fp}],
                }
            }
        }
        rep = audit_2023.assess_migration(vars_m, esp_evil)
        self.assertEqual(rep["dbx_real_revocation_count"], 0)
        self.assertEqual(rep["dbx_placeholder_count"], 1)
        self.assertEqual(rep["binaries"][0]["current_state"], "UNTRUSTED_SIGNER")
        self.assertFalse(rep["summary"]["ready_for_2023_only"])
        md = audit_2023.render_report(rep)
        self.assertIn("`0` real", md)
        self.assertIn("empty SHA-256 placeholder", md)

    def test_legacy_unrevoked_vs_modern_2023_safe(self) -> None:
        modern_fp = "aa" * 32
        legacy_fp = "cc" * 32
        vars_m = {
            "secure_boot_enable": 1,
            "sigdbs": {
                "KEK": [{"subject": "CN=FWLab KEK", "sha256": "dd" * 32}],
                "db": [
                    {"subject": "CN=FWLab Signature Database Key", "sha256": modern_fp},
                    {"subject": "CN=FWLab Legacy UEFI CA 2011", "sha256": legacy_fp},
                ],
            },
            "dbx_sha256": [fm.EMPTY_SHA256],
        }
        esp_legacy = {
            "files": {
                "/EFI/BOOT/BOOTX64.EFI": {
                    "present": True,
                    "authenticode_sha256": "33" * 32,
                    "signers": [{"subject": "CN=FWLab Legacy UEFI CA 2011", "sha256": legacy_fp}],
                }
            }
        }
        rep_leg = audit_2023.assess_migration(vars_m, esp_legacy)
        self.assertEqual(rep_leg["binaries"][0]["post_2023_state"], "WILL_BREAK_AFTER_2011_REMOVAL")
        self.assertFalse(rep_leg["summary"]["ready_for_2023_only"])

        esp_mod = {
            "files": {
                "/EFI/BOOT/BOOTX64.EFI": {
                    "present": True,
                    "authenticode_sha256": "44" * 32,
                    "signers": [{"subject": "CN=FWLab Signature Database Key", "sha256": modern_fp}],
                }
            }
        }
        rep_mod = audit_2023.assess_migration(vars_m, esp_mod)
        self.assertEqual(rep_mod["binaries"][0]["post_2023_state"], "SAFE_ON_2023_CA")
        self.assertTrue(rep_mod["summary"]["ready_for_2023_only"])


class DetectAndDrillTests(unittest.TestCase):
    def _base_fixture(self) -> tuple[dict, dict, dict, dict]:
        db_cert = {"subject": "CN=FWLab Signature Database Key", "sha256": "aa" * 32}
        manifest = {
            "images": {"OVMF_CODE.fd": "1" * 64, "OVMF_VARS.fd": "2" * 64, "esp.img": "3" * 64},
            "code": {"modules": {}, "containers": {}},
            "vars": {
                "variables": {},
                "sigdbs": {"PK": [], "KEK": [], "db": [db_cert], "dbx": []},
                "dbx_sha256": [fm.EMPTY_SHA256],
                "dbx_real_sha256": [],
                "dbx_placeholder_count": 1,
                "secure_boot_enable": 1,
                "boot_info": {"BootOrder": ["0002"]},
            },
            "esp": {
                "files": {
                    "/EFI/BOOT/BOOTX64.EFI": {
                        "present": True,
                        "sha256": "5" * 64,
                        "authenticode_sha256": "6" * 64,
                        "signers": [db_cert],
                        "sb_valid": True,
                        "sb_detail": "Signature verification OK",
                    }
                }
            },
        }
        hashes = {"pcr_sha256_replayed": {str(i): "0" * 64 for i in range(24)}}
        guest = {"complete": True, "pcr_sha256": {str(i): "0" * 64 for i in range(8)}, "efivar_list": [], "efivars_decoded": {"SecureBoot": 1, "SetupMode": 0}}
        return manifest, [], guest, hashes

    def _run_mock_detect(self, cur_manifest: dict, cur_meta: dict, cur_guest: dict | None = None) -> dict:
        base_m, base_ev, base_g, base_h = self._base_fixture()
        with tempfile.TemporaryDirectory(prefix="fwlab-unit-det-") as td:
            bdir = Path(td) / "base"
            adir = Path(td) / "active"
            bdir.mkdir()
            adir.mkdir()
            (bdir / "manifest.json").write_text(json.dumps(base_m), encoding="utf-8")
            (bdir / "eventlog.json").write_text(json.dumps(base_ev), encoding="utf-8")
            (bdir / "guest_telemetry.json").write_text(json.dumps(base_g), encoding="utf-8")
            (bdir / "hashes.json").write_text(json.dumps(base_h), encoding="utf-8")
            (adir / "run_meta.json").write_text(json.dumps(cur_meta), encoding="utf-8")
            (adir / "guest_telemetry.json").write_text(json.dumps(cur_guest or base_g), encoding="utf-8")
            (adir / "eventlog.bin").write_bytes(b"\x00")
            with mock.patch.object(fm, "build_offline_manifest", return_value=cur_manifest), \
                 mock.patch.object(ta, "parse_eventlog", return_value=[]), \
                 mock.patch.object(ta, "replay_pcrs_sha256", return_value={str(i): "0" * 64 for i in range(24)}):
                return det.detect_against_baseline(adir, bdir)

    def test_untrusted_signer_triggers_esp_signature_invalid(self) -> None:
        cur_m, _, _, _ = self._base_fixture()
        cur_m["images"]["esp.img"] = "9" * 64
        cur_m["esp"]["files"]["/EFI/BOOT/BOOTX64.EFI"] = {
            "present": True,
            "sha256": "8" * 64,
            "authenticode_sha256": "7" * 64,
            "signers": [{"subject": "CN=Rogue CA", "sha256": "ff" * 32}],
            "sb_valid": False,
            "sb_detail": "Signature verification failed",
        }
        rep = self._run_mock_detect(cur_m, {"scenario_id": "T1", "scenario_name": "Untrusted", "boot_blocked_by_secure_boot": False})
        ids = {a["id"] for a in rep["alerts"]}
        self.assertIn("esp_signature_invalid", ids)
        self.assertIn("Signature verification failed", next(a["detail"] for a in rep["alerts"] if a["id"] == "esp_signature_invalid"))
        md = det.render_markdown(rep)
        self.assertIn("SIGNATURE INVALID/UNTRUSTED", md)

    def test_s5c_takeaway_mentions_zero_collateral_outage(self) -> None:
        cur_m, _, _, _ = self._base_fixture()
        cur_m["images"]["OVMF_VARS.fd"] = "4" * 64
        rev_hash = "ab" * 32
        cur_m["vars"]["dbx_sha256"] = [rev_hash, fm.EMPTY_SHA256]
        cur_m["vars"]["dbx_real_sha256"] = [rev_hash]
        cur_m["vars"]["variables"]["dbx-guid"] = {"name": "dbx", "guid": "guid", "size": 76, "sha256": "cd" * 32}
        rep = self._run_mock_detect(cur_m, {"scenario_id": "S5c", "scenario_name": "Modern after dbx", "boot_blocked_by_secure_boot": False})
        lesson = rep["host_vs_guest"]["lesson"]
        self.assertIn("CA-2023", lesson)
        self.assertIn("zero collateral outage", lesson)
        self.assertNotIn("Unauthorized CA", lesson)
        md = det.render_markdown(rep)
        self.assertIn("empty SHA-256 placeholder", md)

    def test_s4b_and_s2_takeaways_are_specific(self) -> None:
        cur_s4b, _, _, _ = self._base_fixture()
        cur_s4b["vars"]["secure_boot_enable"] = 0
        rep_s4b = self._run_mock_detect(
            cur_s4b,
            {"scenario_id": "S4b", "scenario_name": "SB off", "boot_blocked_by_secure_boot": False},
            {"complete": True, "pcr_sha256": {str(i): "0" * 64 for i in range(8)}, "efivar_list": [], "efivars_decoded": {"SecureBoot": 0, "SetupMode": 0}},
        )
        self.assertIn("disabled", rep_s4b["host_vs_guest"]["lesson"].lower())

        cur_s2, _, _, _ = self._base_fixture()
        cur_s2["vars"]["boot_info"] = {"BootOrder": ["0099", "0002"]}
        rep_s2 = self._run_mock_detect(cur_s2, {"scenario_id": "S2", "scenario_name": "BootOrder", "boot_blocked_by_secure_boot": False})
        self.assertIn("PCR[1]", rep_s2["host_vs_guest"]["lesson"])

    def test_drill_scoring_rejects_junk_and_catches_fp(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fwlab-unit-drill-") as td:
            truth_path = Path(td) / ".ground_truth.json"
            with mock.patch.object(drill, "TRUTH_FILE", truth_path):
                truth_path.write_text(
                    json.dumps({
                        "scenario_id": "S4",
                        "compromised": True,
                        "expected_pcrs": [7],
                        "fix_hint": "Remove rogue CA from db.",
                        "difficulty": "hard",
                        "started_at": 0.0,
                    }),
                    encoding="utf-8",
                )
                with contextlib.redirect_stdout(io.StringIO()):
                    r_junk = drill.submit_verdict("yes", "S4", "7", "x")
                self.assertEqual(r_junk["breakdown"]["remediation"], "0/10")
                self.assertEqual(r_junk["score"], 90)
                with contextlib.redirect_stdout(io.StringIO()):
                    r_good = drill.submit_verdict("yes", "S4", "7", "Remove rogue CA from db and verify PCR[7].")
                self.assertEqual(r_good["score"], 100)

                truth_path.write_text(
                    json.dumps({
                        "scenario_id": "S0",
                        "compromised": False,
                        "expected_pcrs": [],
                        "fix_hint": "No change.",
                        "difficulty": "easy",
                        "started_at": 0.0,
                    }),
                    encoding="utf-8",
                )
                with contextlib.redirect_stdout(io.StringIO()):
                    r_tn = drill.submit_verdict("no", "S0", "", "No change — keep baseline monitoring active.")
                self.assertEqual(r_tn["outcome"], "TRUE_NEGATIVE")
                self.assertEqual(r_tn["score"], 100)
                with contextlib.redirect_stdout(io.StringIO()):
                    r_fp = drill.submit_verdict("yes", "S1", "0", "Reflash OVMF_CODE.fd")
                self.assertEqual(r_fp["outcome"], "FALSE_POSITIVE")
                self.assertEqual(r_fp["score"], 0)

    def test_sb_denial_patterns_cover_dbx_and_forbidden(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fwlab-unit-sb-") as td:
            log = Path(td) / "ovmf_debug.log"
            log.write_text(
                "Loading driver\n"
                "DxeImageVerificationLib: Image is forbidden by DBX\n"
                "The image was found in DBX\n",
                encoding="utf-8",
            )
            hits = run_vm.extract_sb_denial_lines(log)
            self.assertEqual(len(hits), 2)


class ClaudeAuditRegressionTests(unittest.TestCase):
    """Negative security tests reproducing all 4 findings from Claude's audit."""

    def _gen_cert_pair(self, out_dir: Path, name: str, cn: str) -> tuple[Path, Path, str, str]:
        key = out_dir / f"{name}.key"
        crt = out_dir / f"{name}.crt"
        subprocess.run(
            [
                "openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(key), "-out", str(crt),
                "-days", "365", "-nodes", "-sha256", "-subj", f"/CN={cn}/",
            ],
            check=True,
            capture_output=True,
        )
        der = subprocess.run(
            ["openssl", "x509", "-in", str(crt), "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        fp = hashlib.sha256(der).hexdigest()
        pem = crt.read_text(encoding="utf-8")
        return key, crt, fp, pem

    def test_attack_bitflip_and_addcert_spoof_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fwlab-sig-") as td:
            d = Path(td)
            db_key, db_crt, db_fp, db_pem = self._gen_cert_pair(d, "db", "FWLab Signature Database Key")
            atk_key, atk_crt, _atk_fp, _atk_pem = self._gen_cert_pair(d, "atk", "External CA 2026")

            raw_pe = d / "boot.unsigned.efi"
            raw_pe.write_bytes(_make_minimal_pe32plus())

            good_pe = d / "boot.good.efi"
            subprocess.run(
                ["sbsign", "--key", str(db_key), "--cert", str(db_crt), "--output", str(good_pe), str(raw_pe)],
                check=True,
                capture_output=True,
            )
            db_certs_pem = [{"sha256": db_fp, "subject": "CN=FWLab Signature Database Key", "pem": db_pem}]

            # Baseline good binary must pass real sbverify
            ok_res = fm.verify_efi_against_db_certs(good_pe, db_certs_pem)
            self.assertTrue(ok_res["sb_valid"])
            self.assertEqual(len(ok_res["verified_db_certs"]), 1)

            # Attack A: 1-bit flip in .text of validly signed PE
            flipped_pe = d / "boot.flipped.efi"
            buf = bytearray(good_pe.read_bytes())
            buf[0x200] ^= 0x01
            flipped_pe.write_bytes(bytes(buf))
            flip_res = fm.verify_efi_against_db_certs(flipped_pe, db_certs_pem)
            self.assertFalse(flip_res["sb_valid"])
            self.assertEqual(flip_res["verified_db_certs"], [])

            # Attack B: signed with foreign key + --addcert db.crt embedded inside PKCS#7 bag
            spoof_pe = d / "boot.spoof.efi"
            subprocess.run(
                [
                    "sbsign", "--key", str(atk_key), "--cert", str(atk_crt),
                    "--addcert", str(db_crt), "--output", str(spoof_pe), str(raw_pe),
                ],
                check=True,
                capture_output=True,
            )
            # Confirm attacker succeeded in embedding db.crt inside PKCS#7 cert bag
            embedded = pe_auth.inspect_efi_file(spoof_pe)
            self.assertTrue(any(s["sha256"] == db_fp for s in embedded["signers"]))
            # Real sbverify MUST reject it!
            spoof_res = fm.verify_efi_against_db_certs(spoof_pe, db_certs_pem)
            self.assertFalse(spoof_res["sb_valid"])
            self.assertEqual(spoof_res["verified_db_certs"], [])

            # Both attacks MUST trigger esp_signature_invalid in detect_against_baseline
            # AND INVALID_SIGNATURE (not ready) in audit_2023.assess_migration
            for label, pe_path, res in (("bitflip", flipped_pe, flip_res), ("addcert", spoof_pe, spoof_res)):
                info = pe_auth.inspect_efi_file(pe_path)
                cur_m = {
                    "images": {"OVMF_CODE.fd": "1" * 64, "OVMF_VARS.fd": "2" * 64, "esp.img": "9" * 64},
                    "code": {"modules": {}, "containers": {}},
                    "vars": {
                        "variables": {},
                        "sigdbs": {"PK": [], "KEK": [], "db": [{"subject": "CN=FWLab Signature Database Key", "sha256": db_fp}], "dbx": []},
                        "dbx_sha256": [fm.EMPTY_SHA256],
                        "dbx_real_sha256": [],
                        "dbx_placeholder_count": 1,
                        "secure_boot_enable": 1,
                        "boot_info": {"BootOrder": ["0002"]},
                    },
                    "esp": {
                        "files": {
                            "/EFI/BOOT/BOOTX64.EFI": {
                                "present": True,
                                "sha256": fm.sha256_file(pe_path),
                                "authenticode_sha256": info["authenticode_sha256"],
                                "signers": info["signers"],
                                "sb_valid": res["sb_valid"],
                                "verified_db_certs": res["verified_db_certs"],
                                "sb_detail": res["sb_detail"],
                            }
                        }
                    },
                }
                base_m = json.loads(json.dumps(cur_m))
                base_m["images"]["esp.img"] = "3" * 64
                base_m["esp"]["files"]["/EFI/BOOT/BOOTX64.EFI"]["sb_valid"] = True
                base_m["esp"]["files"]["/EFI/BOOT/BOOTX64.EFI"]["verified_db_certs"] = [{"subject": "CN=FWLab Signature Database Key", "sha256": db_fp}]
                base_m["esp"]["files"]["/EFI/BOOT/BOOTX64.EFI"]["sha256"] = "5" * 64
                guest = {"complete": True, "pcr_sha256": {str(i): "0" * 64 for i in range(8)}, "efivar_list": [], "efivars_decoded": {"SecureBoot": 1, "SetupMode": 0}}
                hashes = {"pcr_sha256_replayed": {str(i): "0" * 64 for i in range(24)}}
                bdir = d / f"base-{label}"
                adir = d / f"act-{label}"
                bdir.mkdir()
                adir.mkdir()
                (bdir / "manifest.json").write_text(json.dumps(base_m), encoding="utf-8")
                (bdir / "eventlog.json").write_text("[]", encoding="utf-8")
                (bdir / "guest_telemetry.json").write_text(json.dumps(guest), encoding="utf-8")
                (bdir / "hashes.json").write_text(json.dumps(hashes), encoding="utf-8")
                (adir / "run_meta.json").write_text(json.dumps({"scenario_id": label, "scenario_name": label, "boot_blocked_by_secure_boot": False}), encoding="utf-8")
                (adir / "guest_telemetry.json").write_text(json.dumps(guest), encoding="utf-8")
                (adir / "eventlog.bin").write_bytes(b"\x00")
                with mock.patch.object(fm, "build_offline_manifest", return_value=cur_m), \
                     mock.patch.object(ta, "parse_eventlog", return_value=[]), \
                     mock.patch.object(ta, "replay_pcrs_sha256", return_value={str(i): "0" * 64 for i in range(24)}):
                    rep = det.detect_against_baseline(adir, bdir)
                ids = {a["id"] for a in rep["alerts"]}
                self.assertIn("esp_signature_invalid", ids, f"{label} missed esp_signature_invalid!")
                self.assertNotIn("passed Secure Boot cleanly", rep["host_vs_guest"]["lesson"])

                aud = audit_2023.assess_migration(cur_m["vars"], cur_m["esp"], expected_modern_fps={db_fp})
                self.assertEqual(aud["binaries"][0]["current_state"], "INVALID_SIGNATURE", label)
                self.assertFalse(aud["summary"]["ready_for_2023_only"], label)

    def test_missing_eventlog_and_missing_pcrs_fail_closed(self) -> None:
        base_m, base_ev, base_g, base_h = DetectAndDrillTests()._base_fixture()
        with tempfile.TemporaryDirectory(prefix="fwlab-failclosed-") as td:
            bdir = Path(td) / "base"
            adir = Path(td) / "act"
            bdir.mkdir()
            adir.mkdir()
            (bdir / "manifest.json").write_text(json.dumps(base_m), encoding="utf-8")
            (bdir / "eventlog.json").write_text(json.dumps(base_ev), encoding="utf-8")
            (bdir / "guest_telemetry.json").write_text(json.dumps(base_g), encoding="utf-8")
            (bdir / "hashes.json").write_text(json.dumps(base_h), encoding="utf-8")
            (adir / "run_meta.json").write_text(json.dumps({"scenario_id": "T2", "scenario_name": "Missing", "boot_blocked_by_secure_boot": False}), encoding="utf-8")
            # Missing eventlog.bin + partial PCRs (only PCR 0)
            bad_guest = {"complete": True, "pcr_sha256": {"0": "0" * 64}, "efivar_list": [], "efivars_decoded": {"SecureBoot": 1, "SetupMode": 0}}
            (adir / "guest_telemetry.json").write_text(json.dumps(bad_guest), encoding="utf-8")
            with mock.patch.object(fm, "build_offline_manifest", return_value=base_m):
                rep = det.detect_against_baseline(adir, bdir)
            alerts_by_id = {a["id"]: a for a in rep["alerts"]}
            self.assertIn("tpm_eventlog_missing", alerts_by_id)
            self.assertEqual(alerts_by_id["tpm_eventlog_missing"]["severity"], "critical")
            self.assertIn("tpm_pcr_telemetry_missing", alerts_by_id)
            self.assertEqual(alerts_by_id["tpm_pcr_telemetry_missing"]["severity"], "critical")
            self.assertNotIn("agree with baseline", rep["host_vs_guest"]["lesson"])

    def test_blind_drill_anti_grep_and_word_boundary_scoring(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fwlab-antigrep-") as td:
            art = Path(td)
            (art / "nvram_vars.json").write_text(
                json.dumps({"db": [{"subject": "CN=FWLab Rogue Attacker DB Key"}], "boot_info": {"Boot0099": "FWLab Red Boot Entry", "Driver0001": "FWLab Canary Driver"}}),
                encoding="utf-8",
            )
            (art / "guest_telemetry.json").write_text(
                json.dumps({"efivar_list": ["FWLabCanary-1234"], "efivars_decoded": {"FWLabCanary": "FWLAB_S1_CANARY_V1"}}),
                encoding="utf-8",
            )
            (art / "ovmf_debug.log").write_text("[FWLAB-CANARY-DXE] marker=FWLAB_S1_CANARY_ACTIVE CanaryDxe\n", encoding="utf-8")
            import random
            drill.sanitize_exercise_artifacts(art, random.Random(123))
            bad_re = re.compile(r"rogue|attacker|canary|red boot entry", re.IGNORECASE)
            for p in art.iterdir():
                text = p.read_text(encoding="utf-8")
                self.assertIsNone(bad_re.search(text), f"Leak remained in {p.name}: {text}")

            # Word-boundary fix keyword scoring ("scan"/"because" must NOT match "ca")
            truth_path = art / ".ground_truth.json"
            truth_path.write_text(
                json.dumps({
                    "scenario_id": "S4",
                    "compromised": True,
                    "expected_pcrs": [7],
                    "fix_hint": "Remove unauthorized CA from db.",
                    "difficulty": "hard",
                    "started_at": 0.0,
                }),
                encoding="utf-8",
            )
            with mock.patch.object(drill, "TRUTH_FILE", truth_path):
                with contextlib.redirect_stdout(io.StringIO()):
                    r_false_hit = drill.submit_verdict("yes", "S4", "7", "scan because everything looks fine")
                self.assertEqual(r_false_hit["breakdown"]["remediation"], "0/10")
                with contextlib.redirect_stdout(io.StringIO()):
                    r_real_hit = drill.submit_verdict("yes", "S4", "7", "remove unauthorized ca from db")
                self.assertEqual(r_real_hit["breakdown"]["remediation"], "10/10")

    def test_audit_2023_rejects_neutral_unknown_db_cert(self) -> None:
        modern_fp = "aa" * 32
        neutral_unknown_fp = "ee" * 32
        vars_m = {
            "secure_boot_enable": 1,
            "sigdbs": {
                "KEK": [{"subject": "CN=FWLab KEK", "sha256": "dd" * 32}],
                "db": [
                    {"subject": "CN=FWLab Signature Database Key", "sha256": modern_fp},
                    {"subject": "CN=OEM Partner EFI CA 2026", "sha256": neutral_unknown_fp},
                ],
            },
            "dbx_sha256": [fm.EMPTY_SHA256],
        }
        esp_unknown = {
            "files": {
                "/EFI/BOOT/BOOTX64.EFI": {
                    "present": True,
                    "authenticode_sha256": "77" * 32,
                    "signers": [{"subject": "CN=OEM Partner EFI CA 2026", "sha256": neutral_unknown_fp}],
                    "sb_valid": True,
                    "verified_db_certs": [{"subject": "CN=OEM Partner EFI CA 2026", "sha256": neutral_unknown_fp}],
                }
            }
        }
        rep = audit_2023.assess_migration(vars_m, esp_unknown, expected_modern_fps={modern_fp})
        self.assertEqual(rep["binaries"][0]["current_state"], "UNEXPECTED_DB_CERT")
        self.assertEqual(rep["binaries"][0]["post_2023_state"], "REVIEW_REQUIRED")
        self.assertFalse(rep["summary"]["ready_for_2023_only"])

    def test_missing_tpm_quote_triggers_critical_alert(self) -> None:
        base_m, base_ev, base_g, base_h = DetectAndDrillTests()._base_fixture()
        with tempfile.TemporaryDirectory(prefix="fwlab-quote-") as td:
            bdir = Path(td) / "base"
            adir = Path(td) / "act"
            bdir.mkdir()
            adir.mkdir()
            (bdir / "manifest.json").write_text(json.dumps(base_m), encoding="utf-8")
            (bdir / "eventlog.json").write_text(json.dumps(base_ev), encoding="utf-8")
            (bdir / "guest_telemetry.json").write_text(json.dumps(base_g), encoding="utf-8")
            (bdir / "hashes.json").write_text(json.dumps(base_h), encoding="utf-8")
            (bdir / "tpm_ak.pem").write_text("-----BEGIN PUBLIC KEY-----\nDUMMY\n-----END PUBLIC KEY-----\n", encoding="utf-8")
            (adir / "run_meta.json").write_text(json.dumps({"scenario_id": "T4", "scenario_name": "NoQuote", "boot_blocked_by_secure_boot": False, "attestation_nonce": "00" * 16}), encoding="utf-8")
            (adir / "guest_telemetry.json").write_text(json.dumps(base_g), encoding="utf-8")
            (adir / "eventlog.bin").write_bytes(b"\x00")
            with mock.patch.object(fm, "build_offline_manifest", return_value=base_m), \
                 mock.patch.object(ta, "parse_eventlog", return_value=[]), \
                 mock.patch.object(ta, "replay_pcrs_sha256", return_value={str(i): "0" * 64 for i in range(24)}):
                rep = det.detect_against_baseline(adir, bdir)
            alerts_by_id = {a["id"]: a for a in rep["alerts"]}
            self.assertIn("tpm_quote_verification_failed", alerts_by_id)
            self.assertEqual(alerts_by_id["tpm_quote_verification_failed"]["severity"], "critical")
            self.assertFalse(rep["host_vs_guest"]["tpm_quote_verified"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
