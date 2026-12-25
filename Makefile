SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

S ?= 0
SCENARIO_FILE := $(if $(filter 1,$(S)),scenarios/s1_canary_dxe.yaml,scenarios/s0_baseline.yaml)

.PHONY: help build baseline run detect reset test clean-work

help:
	@echo "FWLab Stage 1 (local-only, zero sudo, zero guest network):"
	@echo "  make build     Build UEFIExtract, OVMF S0/S1, FwLabBoot.efi, keys, and guest ESP"
	@echo "  make baseline  Run S0 and freeze baseline hashes, manifest, PCRs, and event log"
	@echo "  make run S=0|1 Run scenario S0 (baseline) or S1 (CanaryDxe) into work/active/"
	@echo "  make detect    Run offline + guest detection diff against baseline"
	@echo "  make reset     Restore work/active/ flash, ESP, and TPM state to baseline hashes"
	@echo "  make test      Run S1 TP check, reset hash check, and 10 clean S0 runs (0 FP)"
	@echo "  make clean-work Remove work/active/ and work/baseline/ (keeps built firmware)"

build:
	bash firmware/build_ovmf.sh
	bash keys/gen_keys.sh
	bash guest/build_guest.sh

baseline:
	python3 vm/run_vm.py --scenario scenarios/s0_baseline.yaml --out-dir work/active
	python3 analyzer/detect.py --capture-baseline --active-dir work/active --baseline-dir work/baseline

run:
	python3 vm/run_vm.py --scenario $(SCENARIO_FILE) --out-dir work/active

detect:
	python3 analyzer/detect.py --active-dir work/active --baseline-dir work/baseline

reset:
	python3 vm/run_vm.py --reset

test:
	python3 tests/test_stage1.py

clean-work:
	rm -rf work/active work/baseline
