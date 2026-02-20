#![no_main]
ziskos::entrypoint!(main);

mod babyjubjub_elgamal;
mod groth16_precompile;

use babyjubjub_elgamal::verify_elgamal_benchmark;
use groth16_precompile::verify_groth16_bn254_precompile;
use zisk_circom_verify_poc::{decode_batch, poseidon_chain::poseidon_config};
use ziskos::{read_input_slice, set_output};

fn main() {
    let input = read_input_slice();
    let batch = decode_batch(&input).expect("failed to deserialize proof batch");

    let mut valid_count: usize = 0;
    for proof in &batch.proofs {
        if verify_groth16_bn254_precompile(&batch.vk, proof) {
            valid_count += 1;
        }
    }
    let total = batch.proofs.len();

    let poseidon_cfg = poseidon_config();
    let (valid_sums, valid_reenc) = verify_elgamal_benchmark(&batch.elgamal, &poseidon_cfg);
    let total_sums = batch.elgamal.sums.len();
    let total_reenc = batch.elgamal.sums.len();

    set_output(0, u32::try_from(valid_count).expect("too many proofs"));
    set_output(1, u32::try_from(total).expect("too many proofs"));
    set_output(2, if valid_count == total { 1 } else { 0 });
    set_output(3, u32::try_from(valid_sums).expect("too many sum cases"));
    set_output(4, u32::try_from(total_sums).expect("too many sum cases"));
    set_output(5, if valid_sums == total_sums { 1 } else { 0 });
    set_output(6, u32::try_from(valid_reenc).expect("too many re-encryption checks"));
    set_output(7, u32::try_from(total_reenc).expect("too many re-encryption checks"));
    set_output(8, if valid_reenc == total_reenc { 1 } else { 0 });
}
