SHELL := /usr/bin/env bash

PROJECT := zisk_circom_verify_poc
ELF := target/riscv64ima-zisk-zkvm-elf/release/$(PROJECT)

VECTORS_DIR ?= ../circom-compat/test-vectors
NUM_PROOFS ?= 100
NUM_SUMS ?= 100
INPUT ?= build/input_$(NUM_PROOFS).bin
PROOFS_LIST ?= 100

export PATH := $(HOME)/.cargo/bin:$(PATH)

.PHONY: help check build gen run bench bench-range all clean

help:
	@echo "Targets:"
	@echo "  make check                          # host-side cargo check"
	@echo "  make build                          # build ZisK guest ELF"
	@echo "  make gen                            # generate serialized input batch"
	@echo "  make run                            # run ziskemu on generated input"
	@echo "  make bench                          # benchmark (default 100 proofs + 100 sums/reenc)"
	@echo "  make bench-range PROOFS_LIST='10 50 100' NUM_SUMS=100"
	@echo "  make clean"
	@echo ""
	@echo "Config vars:"
	@echo "  NUM_PROOFS=$(NUM_PROOFS)"
	@echo "  NUM_SUMS=$(NUM_SUMS)"
	@echo "  INPUT=$(INPUT)"
	@echo "  VECTORS_DIR=$(VECTORS_DIR)"
	@echo "  PROOFS_LIST=$(PROOFS_LIST)"

check:
	cargo check --release

build:
	cargo-zisk build --release

gen:
	cargo run --release --bin gen_input -- \
		--num-proofs $(NUM_PROOFS) \
		--num-sums $(NUM_SUMS) \
		--vectors-dir $(VECTORS_DIR) \
		--out $(INPUT)

run: build gen
	ziskemu -e $(ELF) -i $(INPUT) -m -x

bench:
	PROOFS_LIST="$(PROOFS_LIST)" NUM_SUMS="$(NUM_SUMS)" ./scripts/benchmark.sh

bench-range: bench

all: run

clean:
	rm -rf build
