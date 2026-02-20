#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

cd "$ROOT_DIR"
export PATH="$HOME/.cargo/bin:$PATH"

ELF="target/riscv64ima-zisk-zkvm-elf/release/zisk_circom_verify_poc"
LOG_DIR="build/logs"
CSV_PATH="build/benchmark.csv"
PROOFS_LIST="${PROOFS_LIST:-100}"
NUM_SUMS="${NUM_SUMS:-100}"

mkdir -p "$LOG_DIR"

if ! command -v ziskemu >/dev/null 2>&1; then
  echo "ziskemu not found in PATH"
  exit 1
fi

if ! command -v cargo-zisk >/dev/null 2>&1; then
  echo "cargo-zisk not found in PATH"
  exit 1
fi

echo "Building zisk guest ELF..."
cargo-zisk build --release

if [[ ! -f "$ELF" ]]; then
  echo "ELF not found: $ELF"
  exit 1
fi

echo "proofs,homomorphic_sums,elapsed_wall_hms,max_rss_kb,process_rom_duration_s,total_cost,valid_proofs,total_proofs,all_proofs_valid,valid_sums,total_sums,all_sums_valid,valid_reenc,total_reenc,all_reenc_valid" > "$CSV_PATH"

run_idx=0
for n in $PROOFS_LIST; do
  run_idx=$((run_idx + 1))
  input_file="build/input_${n}.bin"
  log_file="${LOG_DIR}/run_${n}.log"
  clean_file="${LOG_DIR}/run_${n}.clean.log"

  echo "[run ${run_idx}] Generating input batch (proofs=${n}, sums=${NUM_SUMS})..."
  cargo run --release --bin gen_input -- --num-proofs "$n" --num-sums "$NUM_SUMS" --out "$input_file" > "${LOG_DIR}/gen_${n}.log" 2>&1

  echo "[run ${run_idx}] Running ziskemu..."
  /usr/bin/time -v ziskemu -e "$ELF" -i "$input_file" -m -x > "$log_file" 2>&1

  sed -E 's/\x1B\[[0-9;]*[mK]//g' "$log_file" > "$clean_file"

  elapsed_wall="$(grep -F "Elapsed (wall clock) time" "$clean_file" | awk -F': ' '{print $2}' | tail -n1)"
  max_rss="$(grep -F "Maximum resident set size" "$clean_file" | awk -F': ' '{print $2}' | tail -n1)"
  process_rom_duration="$(grep -E "process_rom\(\) steps=.* duration=" "$clean_file" | sed -E 's/.* duration=([0-9.]+).*/\1/' | tail -n1)"
  total_cost="$(grep -E "^TOTAL COST:" "$clean_file" | awk '{print $3}' | tail -n1)"

  mapfile -t outs < <(grep -E '^[0-9a-fA-F]{8}$' "$clean_file" | tail -n 9)
  if [[ "${#outs[@]}" -ne 9 ]]; then
    echo "Could not parse zisk outputs for n=${n}. See ${clean_file}"
    exit 1
  fi

  valid_proofs=$((16#${outs[0]}))
  total_proofs=$((16#${outs[1]}))
  all_proofs_valid=$((16#${outs[2]}))
  valid_sums=$((16#${outs[3]}))
  total_sums=$((16#${outs[4]}))
  all_sums_valid=$((16#${outs[5]}))
  valid_reenc=$((16#${outs[6]}))
  total_reenc=$((16#${outs[7]}))
  all_reenc_valid=$((16#${outs[8]}))

  echo "${n},${NUM_SUMS},${elapsed_wall},${max_rss},${process_rom_duration},${total_cost},${valid_proofs},${total_proofs},${all_proofs_valid},${valid_sums},${total_sums},${all_sums_valid},${valid_reenc},${total_reenc},${all_reenc_valid}" >> "$CSV_PATH"
  echo "[run ${run_idx}] done: proofs=${valid_proofs}/${total_proofs}, sums=${valid_sums}/${total_sums}, reenc=${valid_reenc}/${total_reenc}, wall=${elapsed_wall}, rss=${max_rss}KB"
done

echo "Benchmark complete. CSV: ${CSV_PATH}"
