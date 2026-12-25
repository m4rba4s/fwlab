# FWLab — Purple-Team Firmware Security Lab (Stage 1)

Local-only, zero-`sudo`, zero-network QEMU/OVMF/TPM2 lab for studying firmware integrity,
measured boot, Secure Boot, and host-vs-guest telemetry divergence.

**Current status:** Stage 1 (`S0` clean baseline + `S1` benign `CanaryDxe` injection).
Not deployed to any public website.

## Safety & Model Boundaries
- Runs completely inside this repository as an unprivileged user (zero `sudo`).
- Never touches host `/sys/firmware/efi/efivars`, ESP, `flashrom`, bootloader, firewall, or Docker.
- Guest VM runs with `-nic none`.
- `CanaryDxe` only logs `[FWLAB-CANARY-DXE]` to debugcon (`0x402`) and creates one volatile `BS+RT` UEFI variable (`FWLabCanary`).
- **What QEMU does NOT model:** Intel Boot Guard, Intel ME/CSME, or hardware SPI flash locks (`BIOS_CNTL`, Protected Ranges). Most CHIPSEC SPI checks prove nothing in a VM.
- Secure Boot in OVMF is only a real boundary when built with `SMM_REQUIRE=TRUE` and run with `cfi.pflash01,secure=on`.

## Quick Start
```bash
make build       # UEFIExtract A78 + EDK II edk2-stable202611 OVMF S0/S1 + FwLabBoot.efi + lab keys + ESP
make baseline    # Run S0 and freeze hashes, UEFIExtract manifest, PCRs, and event log
make run S=1     # Boot S1 (CanaryDxe)
make detect      # Produce work/active/report.{json,md}
make reset       # Restore flash, ESP, and TPM template to exact baseline SHA-256 hashes
make test        # Verify S1 TP, reset SHA-256, and 10 consecutive clean S0 boots (0 FP)
```

## Pinned Versions
See [`versions.lock`](versions.lock):
- `EDK II`: `edk2-stable202611` (`556dcfb466e9f05affeaff881d738807f8156d3c`)
- `UEFITool` (`UEFIExtract`): `A78` (`d69caea4cae06ef8e468f24717af288a1111923a`)
