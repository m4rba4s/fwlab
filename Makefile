SHELL := /usr/bin/bash
.DEFAULT_GOAL := help

S ?= 0
DIFF ?= easy
SCENARIO_FILE := $(if $(filter 1,$(S)),scenarios/s1_canary_dxe.yaml,\
                 $(if $(filter 2,$(S)),scenarios/s2_nvram_bootorder.yaml,\
                 $(if $(filter 3,$(S)),scenarios/s3_esp_unsigned_blocked.yaml,\
                 $(if $(filter 3b,$(S)),scenarios/s3b_esp_signed_drift.yaml,\
                 $(if $(filter 4,$(S)),scenarios/s4_rogue_db_key.yaml,\
                 $(if $(filter 4b,$(S)),scenarios/s4b_secureboot_off.yaml,\
                 $(if $(filter 5,$(S)),scenarios/s5_legacy_loader_unrevoked.yaml,\
                 $(if $(filter 5b,$(S)),scenarios/s5b_legacy_loader_dbx_revoked.yaml,\
                 $(if $(filter 5c,$(S)),scenarios/s5c_modern_2023_after_dbx.yaml,\
                 scenarios/s0_baseline.yaml)))))))))

.PHONY: help build baseline run detect reset audit-2023 exercise test-unit test clean-work

help:
	@echo "FWLab (local-only, zero sudo, zero guest network):"
	@echo "  make build        Build UEFIExtract, OVMF S0, surgical FMMT S1, FwLabBoot(+Alt), keys, ESPs"
	@echo "  make baseline     Run S0, freeze baseline, and derive S2/S4/S4b/S5/S5b NVRAM images"
	@echo "  make run S=<id>   Run scenario: 0 | 1 | 2 | 3 | 3b | 4 | 4b | 5 | 5b | 5c"
	@echo "  make detect       Run offline + TPM2 + guest detection diff against baseline"
	@echo "  make audit-2023   Dry-run CA-2011 -> CA-2023 & dbx readiness audit on ESP/NVRAM"
	@echo "  make exercise     Start blind purple-team drill (DIFF=easy|hard)"
	@echo "  make reset        Restore work/active/ flash, ESP, and TPM state to baseline hashes"
	@echo "  make test-unit    Run fast offline unit & negative tests (no QEMU required)"
	@echo "  make test         Run unit tests + full live suite (S1..S5c, audit-2023, drill, reset, 10x S0)"
	@echo "  make clean-work   Remove work/active/, work/baseline/, work/scenarios/, work/exercise/"

build:
	bash firmware/build_ovmf.sh
	bash keys/gen_keys.sh
	bash guest/build_guest.sh

baseline:
	python3 vm/run_vm.py --scenario scenarios/s0_baseline.yaml --out-dir work/active
	python3 analyzer/detect.py --capture-baseline --active-dir work/active --baseline-dir work/baseline
	python3 scenarios/prepare_nvram_scenarios.py

run:
	python3 vm/run_vm.py --scenario $(SCENARIO_FILE) --out-dir work/active

detect:
	python3 analyzer/detect.py --active-dir work/active --baseline-dir work/baseline

audit-2023:
	python3 analyzer/audit_2023.py --vars work/scenarios/OVMF_VARS.s5.fd --esp work/scenarios/esp.s5.img

exercise:
	python3 exercise/drill.py start --difficulty $(DIFF)

reset:
	python3 vm/run_vm.py --reset

test-unit:
	python3 tests/test_unit.py

test:
	python3 tests/test_unit.py
	python3 tests/test_stage3.py

clean-work:
	rm -rf work/active work/baseline work/scenarios work/exercise
