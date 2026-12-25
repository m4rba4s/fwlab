# FWLab — Purple-Team Firmware Security Lab (Stage 1 + Stage 2)

Local-only, zero-`sudo`, zero-network QEMU/OVMF/TPM2 lab for studying firmware integrity,
Secure Boot enforcement, measured boot (`PCR 0 / 1 / 4 / 7`), and host-vs-guest telemetry divergence.

**Current status:** Stage 1 + Stage 2 (`S0`, `S1`, `S2`, `S3`, `S3b`, `S4`, `S4b`) verified locally.
Not deployed to any public website.

## Scenarios
| ID | Change | Primary Signal |
|---|---|---|
| `S0` | Clean baseline (`SECURE_BOOT + SMM_REQUIRE + TPM2`) | Baseline hashes, `UEFIExtract` manifest, `tpm2_eventlog`, PCR `0..7` |
| `S1` | Surgical `FMMT` injection of `CanaryDxe` into `DXEFV` (`FV2`) | `+1 ADDED / 0 MODIFIED`, `PCR[0]` (DXEFV only), volatile `FWLabCanary` vs clean `OVMF_VARS.fd` |
| `S2` | `Boot0099` prepended to `BootOrder` + `Driver0001` | Offline `virt-fw-vars` boot-config diff + `PCR[1]` |
| `S3` | Unsigned `BOOTX64.EFI` on ESP | Blocked by OVMF Secure Boot + offline `sbverify` fail + ESP diff |
| `S3b` | Signed alternate `BOOTX64.EFI` on ESP | Boots cleanly under Secure Boot; caught by ESP diff + `PCR[4]` |
| `S4` | Rogue attacker X.509 certificate injected into `db` | Offline ESL/X.509 CN + SHA-256 diff + `PCR[7]` (`SecureBoot=1`) |
| `S4b` | `SecureBootEnable=0` | Offline + guest `SecureBoot=0` + `PCR[7]` |

## Safety & Model Boundaries
- Runs strictly inside this repository as an unprivileged user (zero `sudo`).
- Never touches host `/sys/firmware/efi/efivars`, ESP, `flashrom`, bootloader, firewall, or Docker.
- Guest VM runs with `-nic none`.
- **What QEMU does NOT model:** Intel Boot Guard, Intel ME/CSME, or hardware SPI flash locks (`BIOS_CNTL`, Protected Ranges). Most CHIPSEC SPI checks prove nothing in a VM.
- Secure Boot in OVMF is only a real boundary when built with `SMM_REQUIRE=TRUE` and run with `cfi.pflash01,secure=on`.

## Quick Start
```bash
make build       # UEFIExtract A78 + OVMF S0 + surgical FMMT S1 + FwLabBoot(+Alt) + keys + ESPs
make baseline    # Run S0, freeze baseline, and generate S2/S4/S4b NVRAM images
make run S=1     # Run 0 | 1 | 2 | 3 | 3b | 4 | 4b
make detect      # Emit work/active/report.{json,md}
make reset       # Restore flash, ESP, and TPM state to exact baseline SHA-256 hashes
make test        # Verify S1..S4b TP, surgical S1 (+1/~0), reset, and 10 clean S0 runs (0 FP)
```

## Pinned Versions
See [`versions.lock`](versions.lock):
- `EDK II`: `edk2-stable202611` (`556dcfb466e9f05affeaff881d738807f8156d3c`)
- `UEFITool` (`uefiextract`): `A78` (`d69caea4cae06ef8e468f24717af288a1111923a`)
