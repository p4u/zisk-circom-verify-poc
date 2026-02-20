# ZisK Circom Verify PoC

PoC that runs inside ZisK and verifies:

1. Groth16 proofs (from `ark-circom` test vectors) with a custom BN254 verifier.
2. BabyJubJub ElGamal homomorphic sums.
3. One re-encryption per ElGamal entry, where blinders are derived in-circuit as:
   `r1 = Poseidon(seed)`, `r(i+1) = Poseidon(r(i))`.

## What This Repo Contains

- `src/main.rs`: guest entrypoint.
- `src/groth16_precompile.rs`: Groth16 verification using ZisK BN254 primitives.
- `src/babyjubjub_elgamal.rs`: BabyJubJub checks (sum + re-encryption).
- `src/poseidon_chain.rs`: Poseidon chain utilities shared by host/guest.
- `src/bin/gen_input.rs`: host input generator.
- `scripts/benchmark.sh`: benchmark runner used by `make bench`.
- `Makefile`: reproducible commands for local use/CI.

## Implemented Optimizations

- Groth16 verification in guest is custom and uses ZisK BN254 primitives instead of arkworks verifier-in-VM:
  - `add_bn254`, `mul_bn254`, `pairing_batch_bn254`.
- BabyJubJub arithmetic is optimized for ZisK:
  - uses BN254 scalar field modulus (`Fr`) with `arith256_mod` precompile-backed modular ops,
  - uses extended-coordinate formulas (addition/doubling) to avoid inversions during group ops,
  - uses scalar multiplication directly in-circuit for zero-encryption checks,
  - computes `(r*G, r*PK)` with one shared scalar pass for re-encryption validation.
- Re-encryption blinders are derived in-circuit with Poseidon chain:
  - `r1 = Poseidon(seed)`, `r(i+1) = Poseidon(r(i))`.
- Input generation performs native consistency checks before serializing vectors.

## Requirements

- `cargo-zisk` in `PATH`.
- `ziskemu` in `PATH`.
- Rust toolchain available via `rustup` (`~/.cargo/bin` first in `PATH`).
- Circom test vectors available at:
  - `../circom-compat/test-vectors/test.zkey`
  - `../circom-compat/test-vectors/mycircuit.r1cs`
  - `../circom-compat/test-vectors/mycircuit_js/mycircuit.wasm`

## Quick Start

From this folder:

```bash
make build
make gen NUM_PROOFS=100 NUM_SUMS=100
make run NUM_PROOFS=100 NUM_SUMS=100
```

Or run full benchmark directly:

```bash
make bench
```

## Make Targets

```bash
make help
make check
make build
make gen NUM_PROOFS=100 NUM_SUMS=100
make run NUM_PROOFS=100 NUM_SUMS=100
make bench
make bench-range PROOFS_LIST="10 50 100" NUM_SUMS=100
make clean
```

## Benchmark Output

`make bench` writes:

- `build/benchmark.csv`
- `build/logs/run_*.log`

CSV columns include timing/resource metrics plus validity counters for:

- proofs
- homomorphic sums
- re-encryption checks

## Last Benchmark Result (This Machine)

Command:

```bash
make bench
```

Workload:

- 100 Groth16 proofs
- 100 ElGamal homomorphic sums
- 100 ElGamal re-encryption checks

Host machine:

- CPU: AMD Ryzen 7 7840U (8 cores / 16 threads)
- RAM: 59 GiB
- Swap: 8.0 GiB

Results (from `build/benchmark.csv`):

- Elapsed wall time: `0:19.18` (19.18 seconds)
- `process_rom_duration_s`: `17.8269` seconds
- Max RSS: `6,583,444` KB (about 6.28 GiB)
- Total cost: `36,301,964,791`
- Proof validity: `100/100` (all valid)
- Sum validity: `100/100` (all valid)
- Re-encryption validity: `100/100` (all valid)

## Guest Public Outputs

- `0`: valid proofs
- `1`: total proofs
- `2`: all proofs valid flag
- `3`: valid homomorphic sums
- `4`: total homomorphic sums
- `5`: all homomorphic sums valid flag
- `6`: valid re-encryption checks
- `7`: total re-encryption checks
- `8`: all re-encryption checks valid flag
