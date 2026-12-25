# FWLab — Purple-Team Firmware Security Lab (`S0`–`S5c` + Exercise Mode)

Local-only, zero-`sudo`, zero-network QEMU/OVMF/TPM2 lab for studying firmware integrity,
Secure Boot enforcement, `dbx` revocation & CA `2011 → 2023` migration, measured boot (`PCR 0 / 1 / 4 / 7`),
and host-vs-guest telemetry divergence.

**Current status:** P0 + P1 + P2 (`S0`–`S5c`, `audit-2023`, blind `exercise`) verified locally.
Not deployed to any public website.

## Scenarios
| ID | Change | Primary Signal |
|---|---|---|
| `S0` | Clean baseline (`SECURE_BOOT + SMM_REQUIRE + TPM2`) | Baseline hashes, `UEFIExtract` manifest, `tpm2_eventlog`, PCR `0..7` |
| `S1` | Surgical `FMMT` injection of `CanaryDxe` into `DXEFV` (`FV3`) | `+1 ADDED / 0 MODIFIED`, `PCR[0]` (Event #3 only), volatile `FWLabCanary` vs clean `OVMF_VARS.fd` |
| `S2` | `Boot0099` prepended to `BootOrder` + `Driver0001` | Offline `virt-fw-vars` boot-config diff + `PCR[1]` |
| `S3` | Unsigned `BOOTX64.EFI` on ESP | Blocked by OVMF Secure Boot + offline `sbverify` fail + ESP diff |
| `S3b` | Signed alternate `BOOTX64.EFI` on ESP | Boots cleanly under Secure Boot; caught by ESP diff + `PCR[4]` |
| `S4` | Rogue attacker X.509 cert injected into `db` | Offline ESL/X.509 CN + SHA-256 diff + `PCR[7]` (`SecureBoot=1`, `MTC` silenced) |
| `S4b` | `SecureBootEnable=0` | Offline + guest `SecureBoot=0` + `PCR[7]` |
| `S5` | Legacy CA-2011 signed loader (unrevoked) | Boots under `SecureBoot=1`; caught by `pe_auth` + `PCR[4,7]` |
| `S5b` | Same legacy loader after Authenticode SHA-256 added to `dbx` | Blocked by OVMF `dbx` even though CA-2011 remains in `db` |
| `S5c` | Modern CA-2023 ESP on the same `dbx`-updated NVRAM | Boots cleanly — proves zero collateral outage after revocation |

## Quick Start
```bash
make build        # UEFIExtract A78 + OVMF S0 + surgical FMMT S1 + FwLabBoot(+Alt) + keys + ESPs
make baseline     # Run S0, freeze baseline, and generate S2/S4/S4b/S5/S5b NVRAM images
make run S=5b     # Run 0 | 1 | 2 | 3 | 3b | 4 | 4b | 5 | 5b | 5c
make detect       # Emit work/active/report.{json,md}
make audit-2023   # Dry-run CA-2011 -> CA-2023 & dbx readiness audit
make exercise     # Blind purple-team drill (DIFF=easy|hard); score via exercise/drill.py submit
make reset        # Restore flash, ESP, and TPM state to exact baseline SHA-256 hashes
make test         # Full P2 suite: Authenticode, S1..S5c, audit-2023, drill, reset, 10x clean S0
```

## Safety & Model Boundaries
- Runs strictly inside this repository as an unprivileged user (zero `sudo`).
- Never touches host `/sys/firmware/efi/efivars`, ESP, `flashrom`, bootloader, firewall, or Docker.
- Guest VM runs with `-nic none`.
- **What QEMU does NOT model:** Intel Boot Guard, Intel ME/CSME, or hardware SPI flash locks (`BIOS_CNTL`, Protected Ranges). Most CHIPSEC SPI checks prove nothing in a VM.
