# FWLab — Purple-Team Firmware Security Lab (`S0`–`S5c` + Blind Drill)

Local-only, zero-`sudo`, zero-network (`-nic none`) QEMU/OVMF/TPM 2.0 lab for studying UEFI firmware integrity, Secure Boot enforcement, `dbx` revocation & CA `2011 → 2023` migration, measured boot (`PCR 0 / 1 / 4 / 7`), and host-offline vs guest-OS telemetry divergence.

Every scenario runs a full purple-team loop: **controlled firmware/NVRAM/ESP mutation → offline + guest telemetry → causal detection → remediation → clean baseline re-verification**.

---

## Architecture

| Component | Implementation | Role |
|---|---|---|
| Platform | QEMU `q35,smm=on,accel=kvm` (`-smp 1`, `-m 512M`, `-nic none`, protected `cfi.pflash01`) | Isolated x86_64 SMM firmware target |
| Firmware | OVMF from pinned `edk2-stable202611` (`SECURE_BOOT_ENABLE`, `SMM_REQUIRE`, `TPM2_ENABLE`, `NETWORK_ENABLE=FALSE`) | Clean `S0` + surgical `FMMT` `S1` (`CanaryDxe` in `FV3` / `DXEFV`) |
| TPM 2.0 | `swtpm` socket emulator (`tpm-crb` default; overridable via `FWLAB_TPM_DEVICE`) | Real SHA-256 PCR banks & TCG2 event log |
| Trust Store | Self-signed lab `PK`, `KEK`, `db`, `rogue_db`, `legacy_db_2011` (`openssl` + `virt-fw-vars`) | Isolated lab Secure Boot policy (`work/keys/`, `chmod 600`) |
| Guest OS | Minimal busybox initramfs + host kernel (`FWLAB_KERNEL` or auto-detected `/boot/vmlinuz-*`) | Emits TPM PCRs, `binary_bios_measurements`, and `efivarfs` over COM2 |
| Offline Analyzer | `UEFIExtract A78`, `virt-fw-vars`, `mtools`, `sbverify` (per `db` cert), pure-Python `analyzer/pe_auth.py` | Reads flash, NVRAM, ESL/X.509/`dbx`, and ESP offline while VM is powered off; enforces real `sbverify` against every enrolled `db` cert |
| Event-Log & Attestation | `tpm2_eventlog`, `tpm2_quote` (guest), `tpm2_checkquote` (host), `analyzer/tpm_audit.py` | Replays `PCR[0..7]` SHA-256 extensions, verifies cryptographic ECDSA TPM2 quote against host-pinned persistent ECC AK (`0x81010002`) & per-boot random nonce, and fails closed on missing telemetry |
| Migration Auditor | `analyzer/audit_2023.py` | Dry-run CA-2011 → CA-2023 & `dbx` readiness assessment (real `sbverify` + explicit baseline modern CA fingerprint set) |
| Blind Exercise | `exercise/drill.py` (`DIFF=easy\|hard`) | Hides ground truth, neutralizes telltale cert/var/module names against `grep`, and scores with word-boundary matching |

Pinned upstream commits and host toolchain versions are recorded in [`versions.lock`](versions.lock).

---

## Scenarios & Verified Measured-Boot Results

Measured on Linux `7.3.11-300.fc45.x86_64`, QEMU `11.1.4`, `swtpm` `0.10.2`, `edk2-stable202611`, `UEFITool A78`.

| ID | Controlled Change | Boot Status | Changed PCR(s) | Primary Causal Signal |
|---|---|---|---|---|
| `S0` | Clean baseline (`124` executable FFS modules, `28` NVRAM vars, `SecureBoot=1`, `SetupMode=0`) | Boots (~5.0s) | — | Baseline `PCR[0..7]` with `replay_mismatches=[]` |
| `S1` | Surgical `FMMT` injection of `CanaryDxe` into `DXEFV` (`FV3`) | Boots (~5.0–5.6s) | `PCR[0]` | `+1 ADDED / 0 REMOVED / 0 MODIFIED`, Event `#3` (`EV_EFI_PLATFORM_FIRMWARE_BLOB`), volatile `FWLabCanary` absent from offline `OVMF_VARS.fd` |
| `S2` | `Boot0099` prepended to `BootOrder` + `Driver0001` / `DriverOrder` | Boots (~4.7–4.8s) | `PCR[1]` | Offline `virt-fw-vars` diff (`+3 -0 ~1`), `PCR[1]` events `9 → 10` (Events `#14–#18`, `#21`) |
| `S3` | Unsigned `BOOTX64.EFI` on ESP | Blocked (22s timeout) | — (pre-OS) | `esp_signature_invalid` + OVMF Secure Boot denial in `ovmf_debug.log` |
| `S3b` | Signed alternate `BOOTX64.EFI` (trusted `db` key) | Boots (~5.0–5.1s) | `PCR[4]` | ESP diff + Event `#27` (`EV_EFI_BOOT_SERVICES_APPLICATION`, `75cc4e3e2d206772...`) |
| `S4` | Unauthorized X.509 cert (`CN=Third-Party EFI Signing CA 2026`) added to `db` | Boots (~4.7–5.4s) | `PCR[7]` | ESL/X.509 CN + SHA-256 diff (`MTC` ignored), Event `#7` (`EV_EFI_VARIABLE_DRIVER_CONFIG`) |
| `S4b` | `SecureBootEnable=0` | Boots (~4.5–4.6s) | `PCR[7]` | Offline `SecureBootEnable=0` & guest `SecureBoot=0`, `PCR[7]` events `7 → 6` (Event `#4`) |
| `S5` | Legacy CA-2011 cert in `db` + CA-2011-signed loader (no `dbx` hash) | Boots (~4.7–4.9s) | `PCR[4, 7]` | `legacy_signed_loader_unrevoked`; `PCR[4]` Event `#27` + `PCR[7]` events `7 → 8` (Events `#7`, `#26`, `#28`) |
| `S5b` | Same legacy loader after its Authenticode SHA-256 (`75cc4e3e...`) is added to `dbx` | Blocked (22s timeout) | — (pre-OS) | `DxeImageVerificationLib` rejects image via `DBX` even with CA-2011 still in `db` |
| `S5c` | Modern CA-2023 ESP on the same `dbx`-updated NVRAM (`OVMF_VARS.s5b.fd`) | Boots (~4.8–4.9s) | `PCR[7]` | `dbx_revocation_active` (`matching_esp=[]`), Events `#7`, `#8` — zero collateral outage |

### Baseline SHA-256 PCR Bank (`S0`)
```text
PCR[0] = 71cb19fce3c6a108939413150741ff12d2668b30ae880b196f4ecbf9f66d340c
PCR[1] = 707585650c805a9d783f1be769469972946e24b806f6fc35ed48acf9f43e0430
PCR[2] = 3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969
PCR[3] = 3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969
PCR[4] = 1f76c6e85dd1816e89839757e73559e8f3de019dee4849d75c25ddc3aa7f97f4
PCR[5] = 1454eec127c3e83290244ac00cf02e8b5327657b600e8e6059e1c55e069ac526
PCR[6] = 3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969
PCR[7] = ddc16fcddeb924b075fffeafd7c62904785ae8fa22304f22a5943ea997b8bc2a
```

---

## Sample Outputs

### `make run S=1 && make detect` (surgical `FMMT` injection & host-vs-guest divergence)
```markdown
## Offline Firmware Manifest Diff (`UEFIExtract`, executable FFS only)
- Modules: baseline `124` -> current `125` (added=`1`, removed=`0`, modified=`0`)
  - ADDED: `CanaryDxe` GUID=`46574C41-4230-4341-4E41-525930303031` subtype=`DXE driver` size=`0000406A` crc32=`21977242`

## Host-Offline vs Guest-OS Telemetry
- Offline `OVMF_VARS.fd` changed (excl. MTC): `False`
- New guest `efivarfs` entries: `['FWLabCanary-46574c41-4230-5641-5230-303030303031']`
- Guest `FWLabCanary` value: `FWLAB_S1_CANARY_V1`
```

### `make audit-2023` (dry-run migration check)
```markdown
- **db certs:** `['CN=FWLab Signature Database Key', 'CN=FWLab Legacy UEFI CA 2011']`
- **dbx SHA-256 revocations:** `0` real (+`1` empty SHA-256 placeholder from `virt-fw-vars`)

## ESP Binary Assessment
- `/EFI/BOOT/BOOTX64.EFI` | current=`ALLOWED_BY_LEGACY_2011_CA` | post-2011-removal=`WILL_BREAK_AFTER_2011_REMOVAL` | signers=`['CN=FWLab Legacy UEFI CA 2011']` | auth_sha256=`75cc4e3e2d206772...`
- `/EFI/FWLAB/VMLINUZ.EFI` | current=`ALLOWED_BY_2023_CA` | post-2011-removal=`SAFE_ON_2023_CA` | signers=`['CN=FWLab Signature Database Key']` | auth_sha256=`6a41042230eca8b2...`

## Verdict
- Ready for 2023-only db (without breaking boot): **`False`** (will_break=`1`, blocked_by_dbx_now=`0`).
```

### `make run S=5b && make detect` (real OVMF `dbx` block)
```text
DxeImageVerificationLib: Image is signed but SHA256 hash of image is found in DBX.
The image doesn't pass verification: PciRoot(0x0)/Pci(0x2,0x0)/\EFI\BOOT\BOOTX64.EFI
```

---

## Prerequisites

- Hardware virtualization (`/dev/kvm` readable/writable by your user; falls back to TCG if unavailable).
- **Fedora:**
  ```bash
  sudo dnf install -y git cmake gcc gcc-c++ make python3 python3-pyyaml nasm \
    acpica-tools libuuid-devel qemu-system-x86 swtpm swtpm-tools tpm2-tools \
    sbsigntools python3-virt-firmware openssl mtools dosfstools busybox cpio gzip
  ```
- **Debian / Ubuntu:**
  ```bash
  sudo apt install -y git cmake g++ gcc make python3 python3-yaml nasm \
    acpica-tools uuid-dev qemu-system-x86 swtpm swtpm-tools tpm2-tools \
    sbsigntools python3-virt-firmware openssl mtools dosfstools busybox-static cpio gzip
  ```
- **Guest kernel note:** `guest/build_guest.sh` automatically selects the newest readable non-rescue `/boot/vmlinuz-*`. On hosts where `/boot/vmlinuz-*` is mode `0600` (common on Ubuntu), pass a readable kernel image via:
  ```bash
  FWLAB_KERNEL=/path/to/vmlinuz make build
  ```

---

## Quick Start

```bash
make build          # Clone pinned EDK II/UEFITool, build UEFIExtract, OVMF S0, surgical S1, FwLabBoot(+Alt), keys, ESPs
make baseline       # Boot S0, freeze work/baseline/, derive S2/S4/S4b/S5/S5b NVRAM images
make run S=5b       # Run 0 | 1 | 2 | 3 | 3b | 4 | 4b | 5 | 5b | 5c
make detect         # Write work/active/report.{json,md}
make audit-2023     # Dry-run CA-2011 -> CA-2023 & dbx readiness audit
make reset          # Restore work/active/ images & TPM state to exact baseline SHA-256
make test-unit      # Fast offline unit & negative security tests (18 tests, no QEMU required)
make test           # Full suite: unit tests + Authenticode bit-for-bit + S1..S5c (real TPM2 quote) + audit-2023 + anti-grep drill + reset + 10x S0
```

### Companion Interactive Web Lab
A static browser-based forensics showcase built from these real `S0`–`S5c` captures (with WebCrypto `PCR[0..7]` replay and CA-2023 simulator) lives at **`https://low-level-labs.org/labs/fwlab/`** (maintained in the [`m4rba4s/scope-scan`](https://github.com/m4rba4s/scope-scan) repository).

### Blind Purple-Team Exercise
```bash
make exercise DIFF=hard   # or DIFF=easy (includes images + baseline manifests)
# Inspect work/exercise/artifacts/ (ground truth hidden; telltale names neutralized)
python3 exercise/drill.py submit \
  --compromised yes \
  --scenario S4 \
  --pcrs 7 \
  --fix "Remove unauthorized CA certificate from UEFI db and verify PCR[7]."
```

---

## Security & Verification Guarantees

- **Real per-cert `sbverify` enforcement:** `flash_manifest.py` extracts every enrolled X.509 certificate from `OVMF_VARS.fd` (`db`) and executes `sbverify --cert` against each one. `detect.py` and `audit_2023.py` trust an EFI binary **only** when `sbverify` succeeds (`sb_valid=True`), blocking both 1-bit tampering and `--addcert db.crt` PKCS#7 certificate-bag spoofing.
- **Fail-closed telemetry checks:** missing/empty `eventlog.bin` (`tpm_eventlog_missing`), missing/malformed guest `PCR[0..7]` (`tpm_pcr_telemetry_missing`), or missing/invalid cryptographic TPM quotes (`tpm_quote_verification_failed`) raise **CRITICAL** alerts on non-blocked boots instead of reporting clean state.
- **Cryptographic TPM 2.0 attestation:** the host provisions a persistent ECC Attestation Key (`0x81010002`) in `tpmstate.template` and exports `tpm_ak.pem`. On every boot the guest requests a fresh 128-bit random nonce over COM2, executes `tpm2_quote` inside the guest over `PCR[0..7]`, and the host verifies the signature, nonce, and PCR values via `tpm2_checkquote`.
- **Anti-grep blind drills & word-boundary scoring:** `keys/gen_keys.sh` uses a neutral CN (`Third-Party EFI Signing CA 2026`), `exercise/drill.py` randomizes telltale strings in exported artifacts (`nvram_vars.json`, `guest_telemetry.json`, `ovmf_debug.log`), and remediation keywords match on strict word boundaries (`\b...\b`, so `"scan"` / `"because"` never match `"ca"`). `audit_2023.py` never classifies certs by `"Rogue"` substrings — it checks explicit expected modern CA SHA-256 fingerprints.

---

## Safety, Model Boundaries & Known Host Quirks

- **Local-only & unprivileged:** runs entirely inside this repo directory with zero `sudo` during build/run/test. Never touches host `/sys/firmware/efi/efivars`, host ESP, `flashrom`, bootloader, firewall, systemd services, or Docker.
- **Zero guest networking:** QEMU always launches with `-nic none`. Lab signing keys stay in gitignored `work/keys/` (`chmod 600`).
- **What QEMU does NOT model:** Intel Boot Guard, Intel ME/CSME, or hardware SPI flash locks (`BIOS_CNTL`, Protected Ranges). Most CHIPSEC SPI checks prove nothing in a VM.
- **Explicit engineering nuances:**
  - `virt-fw-vars` inserts an empty SHA-256 placeholder (`e3b0c442...`) when creating an empty `dbx`; `flash_manifest.py`, `audit_2023.py`, and `detect.py` separate placeholder entries from real revocations.
  - Guest Linux kernels with `CONFIG_IMA` extend `PCR[10]` outside the UEFI TCG2 BIOS event log; `tpm_audit.py` replays and verifies firmware `PCR[0..7]` strictly.
  - `MTC` (`MonotonicCounter`) increments naturally on every persistent boot and is excluded from security NVRAM diffs (still noted as info in reports).
  - **Intermittent host early-DXE stall:** on Linux `7.3.11` + QEMU `11.1.4` + `edk2-stable202611` (`q35,smm=on,accel=kvm`), both `tpm-crb` and `tpm-tis` exhibit an occasional early DXE stall (around `Tcg2.StructureVersion - 01.01` or `Tcg2Dxe: MeasureVariable`). `vm/run_vm.py` performs up to `2` transparent retries from clean images/TPM state for pre-OS stalls only (`--retries N` or `FWLAB_VM_RETRIES=N`), logging a `WARN` to `stderr` with the last debugcon line and recording `retries_used` in `run_meta.json`. Pass `--retries 0` / `FWLAB_VM_RETRIES=0` to fail on the first stall. Security failures (`expect_boot_blocked` booting into the OS) and non-timeout crashes are never retried.
  - `FWLAB_TPM_DEVICE` can switch between `tpm-crb` (default) and `tpm-tis` (re-run `make baseline` after changing, since the ACPI `TPM2` table shifts `PCR[1]`).

---

## License

[MIT](LICENSE)
