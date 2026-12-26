#!/usr/bin/env python3
"""FWLab VM Runner (local-only): QEMU q35 + SMM + protected pflash + swtpm TPM 2.0, zero network."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import yaml

REPO_DIR = Path(__file__).resolve().parent.parent
WORK_DIR = REPO_DIR / "work"
FW_DIR = WORK_DIR / "firmware"
TPM_TEMPLATE = FW_DIR / "tpmstate.template"
TPM_AK_PEM = FW_DIR / "tpm_ak.pem"
AK_HANDLE = "0x81010002"
ACTIVE_DIR = WORK_DIR / "active"
BASELINE_DIR = WORK_DIR / "baseline"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _free_tcp_port_pair() -> tuple[int, int]:
    """Find two consecutive free localhost TCP ports (required by libtss2-tcti-swtpm)."""
    for _ in range(32):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1:
            s1.bind(("127.0.0.1", 0))
            p1 = int(s1.getsockname()[1])
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
                s2.bind(("127.0.0.1", p1 + 1))
                return p1, p1 + 1
        except OSError:
            continue
    raise RuntimeError("Could not allocate consecutive free localhost TCP ports for swtpm")


def _wait_for_tcp_port(port: int, timeout_sec: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"swtpm TCP port {port} did not open in time")


def _provision_ak(tpm_dir: Path, ak_pem_out: Path) -> None:
    """Provision a persistent ECC Attestation Key at 0x81010002 and export its public PEM."""
    data_port, ctrl_port = _free_tcp_port_pair()
    swtpm_proc = subprocess.Popen(
        [
            "swtpm",
            "socket",
            "--tpmstate",
            f"dir={tpm_dir}",
            "--server",
            f"type=tcp,port={data_port}",
            "--ctrl",
            f"type=tcp,port={ctrl_port}",
            "--flags",
            "startup-clear",
            "--tpm2",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    env = dict(os.environ)
    env["TPM2TOOLS_TCTI"] = f"swtpm:host=127.0.0.1,port={data_port}"
    try:
        _wait_for_tcp_port(data_port, timeout_sec=10.0)
        with tempfile.TemporaryDirectory(prefix="fwlab-ak-") as td:
            ak_ctx = Path(td) / "ak.ctx"
            subprocess.run(["tpm2_flushcontext", "-t"], check=True, env=env, capture_output=True)
            # Clear handle first if an older AK existed (ignore error if absent)
            subprocess.run(
                ["tpm2_evictcontrol", "-C", "o", "-c", AK_HANDLE],
                check=False,
                env=env,
                capture_output=True,
            )
            subprocess.run(
                [
                    "tpm2_createprimary",
                    "-C",
                    "o",
                    "-G",
                    "ecc256:ecdsa-sha256:null",
                    "-g",
                    "sha256",
                    "-a",
                    "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign",
                    "-c",
                    str(ak_ctx),
                ],
                check=True,
                env=env,
                capture_output=True,
            )
            subprocess.run(
                ["tpm2_evictcontrol", "-C", "o", "-c", str(ak_ctx), AK_HANDLE],
                check=True,
                env=env,
                capture_output=True,
            )
            subprocess.run(["tpm2_flushcontext", "-t"], check=True, env=env, capture_output=True)
            subprocess.run(
                ["tpm2_readpublic", "-c", AK_HANDLE, "-f", "pem", "-o", str(ak_pem_out)],
                check=True,
                env=env,
                capture_output=True,
            )
    finally:
        if swtpm_proc.poll() is None:
            swtpm_proc.send_signal(signal.SIGTERM)
            try:
                swtpm_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                swtpm_proc.kill()
                swtpm_proc.wait(timeout=5)


def ensure_tpm_template() -> Path:
    """Create a deterministic swtpm TPM 2.0 template state with a persistent AK (0x81010002)."""
    need_init = not (TPM_TEMPLATE / "tpm2-00.permall").is_file()
    if need_init:
        TPM_TEMPLATE.mkdir(parents=True, exist_ok=True)
        os.chmod(TPM_TEMPLATE, 0o700)
        print(f"[fwlab-vm] Initializing swtpm TPM 2.0 template in {TPM_TEMPLATE}...")
        subprocess.run(
            [
                "swtpm_setup",
                "--tpmstate",
                str(TPM_TEMPLATE),
                "--tpm2",
                "--lock-nvram",
                "--overwrite",
            ],
            check=True,
        )
    if need_init or not TPM_AK_PEM.is_file():
        print(f"[fwlab-vm] Provisioning persistent TPM 2.0 AK ({AK_HANDLE}) -> {TPM_AK_PEM}...")
        _provision_ak(TPM_TEMPLATE, TPM_AK_PEM)
    return TPM_TEMPLATE


def parse_guest_telemetry(raw_path: Path, eventlog_out: Path, *, out_dir: Path | None = None) -> dict[str, Any]:
    """Parse structured telemetry emitted by guest/init on COM2 (/dev/ttyS1)."""
    target_dir = out_dir or eventlog_out.parent
    text = raw_path.read_text(encoding="utf-8", errors="replace") if raw_path.is_file() else ""
    lines = [ln.rstrip("\r") for ln in text.splitlines()]
    in_block = False
    found_begin = False
    found_end = False
    kernel = ""
    pcrs: dict[str, str] = {}
    efivars: dict[str, str] = {}
    efivar_digests: dict[str, dict[str, Any]] = {}
    efivar_list: list[str] = []
    dmesg_lines: list[str] = []
    eventlog_present = False
    eventlog_bytes = b""
    quote_nonce = ""
    quote_blobs: dict[str, bytes] = {}
    quote_err = ""

    for ln in lines:
        if ln == "===FWLAB_BEGIN===":
            in_block = True
            found_begin = True
            continue
        if ln == "===FWLAB_END===":
            found_end = True
            in_block = False
            continue
        if not in_block:
            continue
        if ln.startswith("KERNEL:"):
            kernel = ln.split(":", 1)[1].strip()
        elif ln.startswith("EVENTLOG_B64:"):
            payload = ln.split(":", 1)[1].strip()
            if payload and payload != "MISSING":
                eventlog_bytes = base64.b64decode(payload)
                eventlog_out.write_bytes(eventlog_bytes)
                eventlog_present = True
        elif ln.startswith("TPM_QUOTE_NONCE:"):
            quote_nonce = ln.split(":", 1)[1].strip().lower()
        elif ln.startswith("TPM_QUOTE_MSG_B64:"):
            b64 = ln.split(":", 1)[1].strip()
            if b64:
                quote_blobs["quote.msg"] = base64.b64decode(b64)
        elif ln.startswith("TPM_QUOTE_SIG_B64:"):
            b64 = ln.split(":", 1)[1].strip()
            if b64:
                quote_blobs["quote.sig"] = base64.b64decode(b64)
        elif ln.startswith("TPM_QUOTE_PCR_B64:"):
            b64 = ln.split(":", 1)[1].strip()
            if b64:
                quote_blobs["quote.pcr"] = base64.b64decode(b64)
        elif ln.startswith("TPM_QUOTE_ERR:"):
            quote_err = ln.split(":", 1)[1].strip()
        elif ln.startswith("PCR_SHA256:"):
            parts = ln.split(":", 2)
            if len(parts) == 3:
                pcrs[parts[1]] = parts[2].lower()
        elif ln.startswith("EFIVAR:"):
            parts = ln.split(":", 2)
            if len(parts) == 3:
                efivars[parts[1]] = parts[2].lower()
        elif ln.startswith("EFIVAR_DIGEST:"):
            parts = ln.split(":", 3)
            if len(parts) == 4:
                efivar_digests[parts[1]] = {"size": int(parts[2]), "sha256": parts[3].lower()}
        elif ln.startswith("EFIVAR_LIST:"):
            raw_list = ln.split(":", 1)[1].strip()
            if raw_list and raw_list != "MISSING":
                efivar_list = [x for x in raw_list.split(",") if x]
        elif ln.startswith("DMESG:"):
            dmesg_lines.append(ln.split(":", 1)[1])

    # Decode boolean UEFI variables (4-byte attributes header + 1-byte value)
    decoded_vars: dict[str, Any] = {}
    for k, hx in efivars.items():
        short = k.split("-", 1)[0]
        try:
            b = bytes.fromhex(hx)
        except ValueError:
            continue
        if len(b) >= 5 and short in {"SecureBoot", "SetupMode", "AuditMode", "DeployedMode"}:
            decoded_vars[short] = int(b[4])
        elif len(b) > 4 and short == "FWLabCanary":
            decoded_vars[short] = b[4:].decode("utf-8", errors="replace")
        elif len(b) >= 6 and short in {"BootCurrent"}:
            decoded_vars[short] = f"{int.from_bytes(b[4:6], 'little'):04X}"
        elif short == "BootOrder" and len(b) >= 4:
            entries = [
                f"{int.from_bytes(b[i:i+2], 'little'):04X}"
                for i in range(4, len(b) - 1, 2)
            ]
            decoded_vars[short] = entries

    quote_present = len(quote_blobs) == 3 and all(bool(quote_blobs.get(k)) for k in ("quote.msg", "quote.sig", "quote.pcr"))
    if quote_present:
        for fname, raw_b in quote_blobs.items():
            (target_dir / fname).write_bytes(raw_b)

    return {
        "complete": found_begin and found_end,
        "kernel": kernel,
        "eventlog_present": eventlog_present,
        "eventlog_size": len(eventlog_bytes),
        "eventlog_sha256": hashlib.sha256(eventlog_bytes).hexdigest() if eventlog_bytes else "",
        "quote_present": quote_present,
        "quote_nonce": quote_nonce,
        "quote_err": quote_err,
        "pcr_sha256": pcrs,
        "efivars_raw": efivars,
        "efivars_decoded": decoded_vars,
        "efivar_digests": efivar_digests,
        "efivar_list": sorted(efivar_list),
        "dmesg_lines": dmesg_lines,
    }


def wait_for_socket(sock_path: Path, timeout_sec: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if sock_path.exists() and stat.S_ISSOCK(sock_path.stat().st_mode):
            return
        time.sleep(0.05)
    raise RuntimeError(f"swtpm socket did not appear at {sock_path}")


def copy_clean_state(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    os.chmod(dst, 0o700)


def reset_active_to_baseline() -> dict[str, str]:
    """Restore work/active/ flash, ESP, and TPM template state from work/baseline/."""
    hashes_file = BASELINE_DIR / "hashes.json"
    if not hashes_file.is_file():
        raise RuntimeError(f"Baseline not found at {hashes_file}; run `make baseline` first.")
    expected = json.loads(hashes_file.read_text(encoding="utf-8"))
    ACTIVE_DIR.mkdir(parents=True, exist_ok=True)
    for name in ("OVMF_CODE.fd", "OVMF_VARS.fd", "esp.img"):
        src = BASELINE_DIR / name
        dst = ACTIVE_DIR / name
        if not src.is_file():
            raise RuntimeError(f"Missing baseline image: {src}")
        shutil.copy2(src, dst)
        actual_hash = sha256_file(dst)
        if actual_hash != expected["images"][name]:
            raise RuntimeError(f"Hash mismatch after reset for {name}: {actual_hash} != {expected['images'][name]}")
    copy_clean_state(BASELINE_DIR / "tpmstate", ACTIVE_DIR / "tpmstate")
    for stale in (
        "eventlog.bin",
        "quote.msg",
        "quote.sig",
        "quote.pcr",
        "telem.sock",
        "guest_telemetry.json",
        "guest_telemetry.raw",
        "guest_console.log",
        "ovmf_debug.log",
        "run_meta.json",
        "report.json",
        "report.md",
    ):
        p = ACTIVE_DIR / stale
        if p.exists():
            p.unlink()
    return expected["images"]


SB_DENIAL_PATTERNS = (
    "DxeImageVerificationLib:",
    "The image doesn't pass verification",
    "Image is not signed",
    "is forbidden",
    "found in DBX",
    "found in dbx",
    "Security Violation",
    "Image is not authorized",
    "[Bds] Unable to boot!",
)


def extract_sb_denial_lines(debug_log: Path) -> list[str]:
    if not debug_log.is_file():
        return []
    text = debug_log.read_text(encoding="utf-8", errors="replace")
    hits = []
    for ln in text.splitlines():
        if any(pat.lower() in ln.lower() for pat in SB_DENIAL_PATTERNS):
            hits.append(ln.strip())
    return hits


def _last_debugcon_line(debug_log: Path) -> str:
    if not debug_log.is_file():
        return ""
    lines = [ln.strip() for ln in debug_log.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
    return lines[-1][:160] if lines else ""


def run_scenario(
    scenario_path: Path,
    out_dir: Path,
    *,
    timeout_sec: int | None = None,
    retries: int | None = None,
    keep_tpm_template: bool = True,
) -> dict[str, Any]:
    scenario_path = scenario_path.resolve()
    out_dir = out_dir.resolve()
    scenario = yaml.safe_load(scenario_path.read_text(encoding="utf-8"))
    expect_boot_blocked = bool(scenario.get("expect_boot_blocked", False))
    has_kvm = Path("/dev/kvm").exists() and os.access("/dev/kvm", os.R_OK | os.W_OK)
    default_timeout = 25 if has_kvm else 60
    eff_timeout = int(timeout_sec if timeout_sec is not None else scenario.get("timeout_sec", default_timeout))
    max_retries = max(0, int(retries if retries is not None else os.environ.get("FWLAB_VM_RETRIES", "2")))
    ovmf_code = (REPO_DIR / scenario["ovmf_code"]).resolve()
    ovmf_vars = (REPO_DIR / scenario["ovmf_vars"]).resolve()
    esp_img = (REPO_DIR / scenario["esp_img"]).resolve()
    for p in (ovmf_code, ovmf_vars, esp_img):
        if not p.is_file():
            raise RuntimeError(f"Missing scenario artifact: {p}")

    out_dir.mkdir(parents=True, exist_ok=True)
    active_code = out_dir / "OVMF_CODE.fd"
    active_vars = out_dir / "OVMF_VARS.fd"
    active_esp = out_dir / "esp.img"
    active_tpm = out_dir / "tpmstate"
    tpm_sock = out_dir / "swtpm.sock"
    telem_sock = out_dir / "telem.sock"

    debug_log = out_dir / "ovmf_debug.log"
    console_log = out_dir / "guest_console.log"
    telem_raw = out_dir / "guest_telemetry.raw"
    eventlog_bin = out_dir / "eventlog.bin"
    telem_json = out_dir / "guest_telemetry.json"
    swtpm_log = out_dir / "swtpm.log"
    qemu_stderr_log = out_dir / "qemu_stderr.log"

    swtpm_cmd = [
        "swtpm",
        "socket",
        "--tpmstate",
        f"dir={active_tpm}",
        "--ctrl",
        f"type=unixio,path={tpm_sock},terminate",
        "--tpm2",
        "--log",
        f"file={swtpm_log}",
    ]
    accel_args = (
        ["-machine", "q35,smm=on,accel=kvm", "-cpu", "host"]
        if has_kvm
        else ["-machine", "q35,smm=on,accel=tcg", "-cpu", "max"]
    )
    tpm_device = os.environ.get("FWLAB_TPM_DEVICE", "tpm-crb")
    qemu_cmd = [
        "qemu-system-x86_64",
        *accel_args,
        "-m",
        "512M",
        "-smp",
        "1",  # Single vCPU avoids intermittent QEMU 11.1 + OVMF SMM_REQUIRE AP rendezvous hang at ACPI init
        "-no-reboot",
        "-nographic",
        "-display",
        "none",
        "-nic",
        "none",
        "-global",
        "driver=cfi.pflash01,property=secure,value=on",
        "-global",
        "ICH9-LPC.disable_s3=1",
        "-drive",
        f"if=pflash,format=raw,unit=0,readonly=on,file={active_code}",
        "-drive",
        f"if=pflash,format=raw,unit=1,file={active_vars}",
        "-chardev",
        f"socket,id=chrtpm,path={tpm_sock}",
        "-tpmdev",
        "emulator,id=tpm0,chardev=chrtpm",
        "-device",
        f"{tpm_device},tpmdev=tpm0",
        "-drive",
        f"if=virtio,format=raw,file={active_esp}",
        "-debugcon",
        f"file:{debug_log}",
        "-global",
        "isa-debugcon.iobase=0x402",
        "-serial",
        f"file:{console_log}",
        "-chardev",
        f"socket,id=telem,path={telem_sock},server=on,wait=off",
        "-serial",
        "chardev:telem",
    ]

    for attempt in range(max_retries + 1):
        attestation_nonce = secrets.token_hex(16)
        if keep_tpm_template or not active_tpm.is_dir():
            tmpl = ensure_tpm_template()
            copy_clean_state(tmpl, active_tpm)

        # Do not copy over self if running in-place
        if ovmf_code != active_code.resolve():
            shutil.copy2(ovmf_code, active_code)
        if ovmf_vars != active_vars.resolve():
            shutil.copy2(ovmf_vars, active_vars)
        if esp_img != active_esp.resolve():
            shutil.copy2(esp_img, active_esp)

        for p in (
            debug_log,
            console_log,
            telem_raw,
            eventlog_bin,
            tpm_sock,
            telem_sock,
            swtpm_log,
            qemu_stderr_log,
            out_dir / "quote.msg",
            out_dir / "quote.sig",
            out_dir / "quote.pcr",
        ):
            if p.exists():
                p.unlink()

        stop_telem = threading.Event()

        def _telem_bridge() -> None:
            buf = bytearray()
            nonce_sent = False
            deadline = time.monotonic() + eff_timeout + 5.0
            sock: socket.socket | None = None
            while not stop_telem.is_set() and time.monotonic() < deadline:
                if telem_sock.exists() and stat.S_ISSOCK(telem_sock.stat().st_mode):
                    try:
                        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        s.settimeout(0.2)
                        s.connect(str(telem_sock))
                        sock = s
                        break
                    except OSError:
                        time.sleep(0.03)
                else:
                    time.sleep(0.03)
            if sock is None:
                return
            try:
                with telem_raw.open("wb") as fh:
                    while True:
                        try:
                            chunk = sock.recv(8192)
                        except socket.timeout:
                            if stop_telem.is_set():
                                break
                            continue
                        except OSError:
                            break
                        if not chunk:
                            break
                        fh.write(chunk)
                        fh.flush()
                        if not nonce_sent:
                            buf.extend(chunk)
                            if b"===FWLAB_NONCE_REQ===" in buf:
                                try:
                                    sock.sendall((attestation_nonce + "\n").encode("ascii"))
                                except OSError:
                                    pass
                                nonce_sent = True
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

        telem_thread = threading.Thread(target=_telem_bridge, daemon=True)
        t0 = time.monotonic()
        swtpm_proc = subprocess.Popen(swtpm_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        qemu_rc = -1
        timed_out = False
        try:
            wait_for_socket(tpm_sock, timeout_sec=10.0)
            telem_thread.start()
            try:
                proc = subprocess.run(qemu_cmd, timeout=eff_timeout, capture_output=True, text=True, check=False)
                qemu_rc = proc.returncode
                if qemu_rc != 0:
                    qemu_stderr_log.write_text(proc.stderr or "", encoding="utf-8")
            except subprocess.TimeoutExpired:
                timed_out = True
        finally:
            stop_telem.set()
            telem_thread.join(timeout=2.0)
            if swtpm_proc.poll() is None:
                swtpm_proc.send_signal(signal.SIGTERM)
                try:
                    swtpm_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    swtpm_proc.kill()
                    swtpm_proc.wait(timeout=5)
            for sp in (tpm_sock, telem_sock):
                if sp.exists():
                    sp.unlink()

        elapsed = round(time.monotonic() - t0, 3)
        telemetry = parse_guest_telemetry(telem_raw, eventlog_bin, out_dir=out_dir)
        telem_json.write_text(json.dumps(telemetry, indent=2) + "\n", encoding="utf-8")
        sb_denial_lines = extract_sb_denial_lines(debug_log)
        boot_blocked = bool(
            (timed_out or not telemetry["complete"])
            and any(
                kw in ln.lower()
                for ln in sb_denial_lines
                for kw in (
                    "security violation",
                    "access denied",
                    "failed to load",
                    "not authorized",
                    "verification",
                    "found in dbx",
                    "forbidden",
                )
            )
        )

        meta = {
            "scenario_id": scenario["id"],
            "scenario_name": scenario["name"],
            "scenario_path": str(scenario_path.relative_to(REPO_DIR)),
            "expected_alerts": scenario.get("expected_alerts", []),
            "expect_boot_blocked": expect_boot_blocked,
            "boot_blocked_by_secure_boot": boot_blocked,
            "sb_denial_lines": sb_denial_lines[:15],
            "elapsed_sec": elapsed,
            "qemu_rc": qemu_rc,
            "timed_out": timed_out,
            "retries_used": attempt,
            "telemetry_complete": telemetry["complete"],
            "eventlog_present": telemetry["eventlog_present"],
            "attestation_nonce": attestation_nonce,
            "quote_present": telemetry["quote_present"],
            "images_sha256": {
                "OVMF_CODE.fd": sha256_file(active_code),
                "OVMF_VARS.fd": sha256_file(active_vars),
                "esp.img": sha256_file(active_esp),
            },
            "debugcon_size": debug_log.stat().st_size if debug_log.is_file() else 0,
        }
        (out_dir / "run_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

        if expect_boot_blocked:
            if telemetry["complete"]:
                raise RuntimeError(f"SECURITY FAILURE: {scenario['id']} booted into guest instead of being blocked by Secure Boot!")
            if boot_blocked:
                return meta
            if attempt < max_retries:
                last_dbg = _last_debugcon_line(debug_log)
                print(
                    f"[fwlab-vm] WARN: {scenario['id']} hit early OVMF/KVM stall after {eff_timeout}s "
                    f"(last debugcon: {last_dbg!r}); retrying ({attempt + 1}/{max_retries})...",
                    file=sys.stderr,
                )
                continue
            raise RuntimeError(f"{scenario['id']} timed out without Secure Boot denial log in {debug_log}")

        if timed_out and not telemetry["complete"]:
            if attempt < max_retries:
                last_dbg = _last_debugcon_line(debug_log)
                print(
                    f"[fwlab-vm] WARN: {scenario['id']} hit early OVMF/KVM stall after {eff_timeout}s "
                    f"(last debugcon: {last_dbg!r}); retrying ({attempt + 1}/{max_retries})...",
                    file=sys.stderr,
                )
                continue
            raise RuntimeError(f"QEMU timed out after {eff_timeout}s; inspect {debug_log} and {console_log}")
        if qemu_rc != 0:
            raise RuntimeError(f"QEMU exited with rc={qemu_rc}; inspect {qemu_stderr_log} and {debug_log}")
        if not telemetry["complete"]:
            raise RuntimeError(f"Guest telemetry incomplete (missing BEGIN/END); inspect {console_log} and {debug_log}")
        return meta

    raise RuntimeError(f"{scenario['id']} failed after {max_retries + 1} attempts")


def main() -> int:
    parser = argparse.ArgumentParser(description="FWLab QEMU + swtpm VM runner")
    parser.add_argument("--scenario", type=Path, help="Path to scenario YAML")
    parser.add_argument("--out-dir", type=Path, default=ACTIVE_DIR, help="Run output directory")
    parser.add_argument("--timeout", type=int, default=None, help="QEMU boot timeout in seconds")
    parser.add_argument("--retries", type=int, default=None, help="Max retries on early OVMF/KVM stall (default: env FWLAB_VM_RETRIES or 2)")
    parser.add_argument("--reset", action="store_true", help="Reset work/active/ to baseline hashes")
    args = parser.parse_args()

    if args.reset:
        imgs = reset_active_to_baseline()
        print("[fwlab-vm] Reset work/active/ to baseline hashes:")
        for k, v in imgs.items():
            print(f"  {k:15s} {v}")
        return 0

    if not args.scenario:
        parser.error("--scenario is required unless --reset is set")

    meta = run_scenario(
        args.scenario.resolve(),
        args.out_dir.resolve(),
        timeout_sec=args.timeout,
        retries=args.retries,
    )
    print(
        f"[fwlab-vm] {meta['scenario_id']} finished in {meta['elapsed_sec']}s "
        f"(rc={meta['qemu_rc']}, eventlog={meta['eventlog_present']})"
    )
    print(f"  OVMF_CODE.fd = {meta['images_sha256']['OVMF_CODE.fd']}")
    print(f"  OVMF_VARS.fd = {meta['images_sha256']['OVMF_VARS.fd']}")
    print(f"  esp.img      = {meta['images_sha256']['esp.img']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
