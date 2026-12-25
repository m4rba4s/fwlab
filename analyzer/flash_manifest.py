#!/usr/bin/env python3
"""Host-side offline firmware manifest builder using in-repo UEFIExtract + virt-fw-vars."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
UEFIEXTRACT_BIN = REPO_DIR / "work" / "build" / "uefiextract" / "uefiextract"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_uefiextract_report(report_path: Path) -> dict[str, dict[str, Any]]:
    """Parse UEFIExtract `report` output into a map of FFS files keyed by GUID."""
    modules: dict[str, dict[str, Any]] = {}
    if not report_path.is_file():
        return modules
    for raw in report_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = [p.strip() for p in raw.split("|")]
        if len(parts) < 6:
            continue
        item_type, subtype, _base, size_hex, crc32 = parts[0], parts[1], parts[2], parts[3], parts[4]
        if item_type != "File" or subtype == "Pad":
            continue
        guid_field = parts[5].lstrip("- ").strip()
        guid = guid_field.upper()
        if len(guid) != 36 or guid.count("-") != 4:
            continue
        name = " | ".join(p for p in parts[6:] if p).strip()
        key = guid
        if key in modules:
            idx = 2
            while f"{guid}#{idx}" in modules:
                idx += 1
            key = f"{guid}#{idx}"
        modules[key] = {
            "guid": guid,
            "name": name,
            "subtype": subtype,
            "size": size_hex,
            "crc32": crc32,
        }
    return modules


def extract_code_manifest(ovmf_code: Path) -> dict[str, Any]:
    """Run UEFIExtract offline on OVMF_CODE.fd and return module inventory + hashes."""
    if not UEFIEXTRACT_BIN.is_file():
        raise RuntimeError(f"UEFIExtract binary not found at {UEFIEXTRACT_BIN}")
    with tempfile.TemporaryDirectory(prefix="fwlab-uefi-") as td:
        tmp_img = Path(td) / "OVMF_CODE.fd"
        shutil.copy2(ovmf_code, tmp_img)
        subprocess.run(
            [str(UEFIEXTRACT_BIN), str(tmp_img), "report"],
            check=True,
            capture_output=True,
            text=True,
            cwd=td,
        )
        report_file = Path(td) / "OVMF_CODE.fd.report.txt"
        modules = parse_uefiextract_report(report_file)

    return {
        "image_path": str(ovmf_code),
        "image_sha256": sha256_file(ovmf_code),
        "image_size": ovmf_code.stat().st_size,
        "module_count": len(modules),
        "modules": dict(sorted(modules.items())),
    }


def extract_vars_manifest(ovmf_vars: Path) -> dict[str, Any]:
    """Inspect OVMF_VARS.fd offline via virt-fw-vars while VM is powered off."""
    proc = subprocess.run(
        ["virt-fw-vars", "-i", str(ovmf_vars), "--output-json", "-"],
        check=True,
        capture_output=True,
        text=True,
    )
    doc = json.loads(proc.stdout)
    summary: dict[str, dict[str, Any]] = {}
    for entry in doc.get("variables", []):
        name = str(entry.get("name", ""))
        guid = str(entry.get("guid", "")).lower()
        data_hex = str(entry.get("data", ""))
        raw = bytes.fromhex(data_hex) if data_hex else b""
        summary[f"{name}-{guid}"] = {
            "name": name,
            "guid": guid,
            "attr": entry.get("attr"),
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    return {
        "image_path": str(ovmf_vars),
        "image_sha256": sha256_file(ovmf_vars),
        "variable_count": len(summary),
        "variables": dict(sorted(summary.items())),
    }


def build_offline_manifest(run_dir: Path) -> dict[str, Any]:
    code_path = run_dir / "OVMF_CODE.fd"
    vars_path = run_dir / "OVMF_VARS.fd"
    esp_path = run_dir / "esp.img"
    return {
        "images": {
            "OVMF_CODE.fd": sha256_file(code_path),
            "OVMF_VARS.fd": sha256_file(vars_path),
            "esp.img": sha256_file(esp_path),
        },
        "code": extract_code_manifest(code_path),
        "vars": extract_vars_manifest(vars_path),
    }


def diff_code_manifests(base: dict[str, Any], cur: dict[str, Any]) -> dict[str, Any]:
    b_mods = base.get("modules", {})
    c_mods = cur.get("modules", {})
    added = []
    removed = []
    changed = []
    for k in sorted(set(b_mods) | set(c_mods)):
        if k not in b_mods:
            added.append({"key": k, **c_mods[k]})
        elif k not in c_mods:
            removed.append({"key": k, **b_mods[k]})
        elif b_mods[k].get("crc32") != c_mods[k].get("crc32") or b_mods[k].get("size") != c_mods[k].get("size"):
            changed.append({"key": k, "baseline": b_mods[k], "current": c_mods[k]})
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "baseline_count": len(b_mods),
        "current_count": len(c_mods),
    }


def diff_vars_manifests(base: dict[str, Any], cur: dict[str, Any]) -> dict[str, Any]:
    b_vars = base.get("variables", {})
    c_vars = cur.get("variables", {})
    added = []
    removed = []
    changed = []
    for k in sorted(set(b_vars) | set(c_vars)):
        if k not in b_vars:
            added.append({"key": k, **c_vars[k]})
        elif k not in c_vars:
            removed.append({"key": k, **b_vars[k]})
        elif b_vars[k].get("sha256") != c_vars[k].get("sha256"):
            changed.append({"key": k, "baseline": b_vars[k], "current": c_vars[k]})
    return {"added": added, "removed": removed, "changed": changed}


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1]).resolve()
    print(json.dumps(build_offline_manifest(target), indent=2))
