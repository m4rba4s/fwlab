SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

S ?= 0
SCENARIO_FILE := $(if $(filter 1,$(S)),scenarios/s1_canary_dxe.yaml,\
                 $(if $(filter 2,$(S)),scenarios/s2_nvram_bootorder.yaml,\
                 $(if $(filter 3,$(S)),scenarios/s3_esp_unsigned_blocked.yaml,\
                 $(if $(filter 3b,$(S)),scenarios/s3b_esp_signed_drift.yaml,\
                 $(if $(filter 4,$(S)),scenarios/s4_rogue_db_key.yaml,\
                 $(if $(filter 4b,$(S)),scenarios/s4b_secureboot_off.yaml,\
                 scenarios/s0_baseline.yaml))))))

.PHONY: help build baseline run detect reset test clean-work

help:
	@echo "FWLab Stage 1+2 (local-only, zero sudo, zero guest network):"
	@echo "  make build        Build UEFIExtract, OVMF S0, surgical FMMT S1, FwLabBoot(+Alt), keys, ESPs"
	@echo "  make baseline     Run S0, freeze baseline, and derive S2/S4/S4b NVRAM images"
	@echo "  make run S=<id>   Run scenario: 0 | 1 | 2 | 3 | 3b | 4 | 4b"
	@echo "  make detect       Run offline + TPM2 + guest detection diff against baseline"
	@echo "  make reset        Restore work/active/ flash, ESP, and TPM state to baseline hashes"
	@echo "  make test         Verify S1-S4b TP, surgical S1 (+1/~0), reset, and 10 clean S0 runs (0 FP)"
	@echo "  make clean-work   Remove work/active/, work/baseline/, and work/scenarios/"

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

reset:
	python3 vm/run_vm.py --reset

test:
	python3 tests/test_stage2.py

clean-work:
	rm -rf work/active work/baseline work/scenarios
