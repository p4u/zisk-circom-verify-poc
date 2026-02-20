use zisk_circom_verify_poc::{G1Raw, ProofWithInputsRaw, VerificationKeyRaw};
use ziskos::zisklib::{add_bn254, mul_bn254, neg_fp_bn254, pairing_batch_bn254};

const IDENTITY_G1: [u64; 8] = {
    let mut tmp = [0u64; 8];
    tmp[4] = 1;
    tmp
};

fn neg_g1_bn254(point: &G1Raw) -> G1Raw {
    if *point == IDENTITY_G1 {
        return *point;
    }

    let mut out = *point;
    let y: [u64; 4] = point[4..8].try_into().expect("invalid G1 encoding");
    let y_neg = neg_fp_bn254(&y);
    out[4..8].copy_from_slice(&y_neg);
    out
}

fn linear_combination_g1(vk: &VerificationKeyRaw, public_inputs: &[[u64; 4]]) -> Option<G1Raw> {
    if vk.gamma_abc_g1.len() != public_inputs.len() + 1 {
        return None;
    }

    let mut acc = vk.gamma_abc_g1[0];
    for (input, base) in public_inputs.iter().zip(vk.gamma_abc_g1.iter().skip(1)) {
        let term = mul_bn254(base, input);
        acc = add_bn254(&acc, &term);
    }
    Some(acc)
}

pub fn verify_groth16_bn254_precompile(
    vk: &VerificationKeyRaw,
    proof: &ProofWithInputsRaw,
) -> bool {
    let vk_x = if let Some(vk_x) = linear_combination_g1(vk, &proof.public_inputs) {
        vk_x
    } else {
        return false;
    };

    let g1_points = [
        proof.a,
        neg_g1_bn254(&vk.alpha_g1),
        neg_g1_bn254(&vk_x),
        neg_g1_bn254(&proof.c),
    ];
    let g2_points = [proof.b, vk.beta_g2, vk.gamma_g2, vk.delta_g2];

    let pairing_result = pairing_batch_bn254(&g1_points, &g2_points);
    let mut one = [0u64; 48];
    one[0] = 1;
    pairing_result == one
}
