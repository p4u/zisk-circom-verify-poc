#[cfg(not(target_os = "zkvm"))]
use ark_bn254::{Bn254, Fq, Fr, G1Affine, G2Affine};
#[cfg(not(target_os = "zkvm"))]
use ark_circom::{read_zkey, CircomBuilder, CircomConfig, CircomReduction};
#[cfg(not(target_os = "zkvm"))]
use ark_crypto_primitives::snark::SNARK;
#[cfg(not(target_os = "zkvm"))]
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
#[cfg(not(target_os = "zkvm"))]
use ark_ed_on_bn254::{
    EdwardsProjective as BabyJubProjective, Fq as BabyJubFq, Fr as BabyJubFr,
};
#[cfg(not(target_os = "zkvm"))]
use ark_ff::{PrimeField, UniformRand};
#[cfg(not(target_os = "zkvm"))]
use ark_groth16::{Groth16, Proof, VerifyingKey};
#[cfg(not(target_os = "zkvm"))]
use clap::Parser;
#[cfg(not(target_os = "zkvm"))]
use std::fs::{self, File};
#[cfg(not(target_os = "zkvm"))]
use std::path::PathBuf;
#[cfg(not(target_os = "zkvm"))]
use std::time::Instant;
#[cfg(not(target_os = "zkvm"))]
use zisk_circom_verify_poc::{
    poseidon_chain::{poseidon_config, poseidon_hash_scalar, scalar_to_raw},
    encode_batch, BabyJubPointRaw, ElGamalBenchmarkRaw, ElGamalCiphertextRaw, ElGamalSumCaseRaw,
    ProofBatchRaw, ProofWithInputsRaw, VerificationKeyRaw,
};

#[cfg(not(target_os = "zkvm"))]
#[derive(Debug, Parser)]
#[command(
    about = "Generate serialized Circom Groth16 proof batches for the zisk precompile verifier"
)]
struct Args {
    #[arg(long, default_value_t = 1)]
    num_proofs: usize,

    #[arg(long, default_value_t = 100)]
    num_sums: usize,

    #[arg(long, default_value = "build/input.bin")]
    out: PathBuf,

    #[arg(long, default_value = "../circom-compat/test-vectors")]
    vectors_dir: PathBuf,
}

#[cfg(not(target_os = "zkvm"))]
const IDENTITY_G1: [u64; 8] = {
    let mut tmp = [0u64; 8];
    tmp[4] = 1;
    tmp
};

#[cfg(not(target_os = "zkvm"))]
const IDENTITY_G2: [u64; 16] = {
    let mut tmp = [0u64; 16];
    tmp[8] = 1;
    tmp
};

#[cfg(not(target_os = "zkvm"))]
fn ensure_exists(path: &PathBuf) -> Result<(), String> {
    if path.exists() {
        Ok(())
    } else {
        Err(format!("missing required file: {}", path.display()))
    }
}

#[cfg(not(target_os = "zkvm"))]
fn fq_to_raw(x: &Fq) -> [u64; 4] {
    x.into_bigint().0
}

#[cfg(not(target_os = "zkvm"))]
fn fr_to_raw(x: &Fr) -> [u64; 4] {
    x.into_bigint().0
}

#[cfg(not(target_os = "zkvm"))]
fn g1_to_raw(p: &G1Affine) -> [u64; 8] {
    if p.is_zero() {
        return IDENTITY_G1;
    }

    let x = fq_to_raw(&p.x);
    let y = fq_to_raw(&p.y);
    [x[0], x[1], x[2], x[3], y[0], y[1], y[2], y[3]]
}

#[cfg(not(target_os = "zkvm"))]
fn g2_to_raw(p: &G2Affine) -> [u64; 16] {
    if p.is_zero() {
        return IDENTITY_G2;
    }

    let xc0 = fq_to_raw(&p.x.c0);
    let xc1 = fq_to_raw(&p.x.c1);
    let yc0 = fq_to_raw(&p.y.c0);
    let yc1 = fq_to_raw(&p.y.c1);
    [
        xc0[0], xc0[1], xc0[2], xc0[3], xc1[0], xc1[1], xc1[2], xc1[3], yc0[0], yc0[1], yc0[2],
        yc0[3], yc1[0], yc1[1], yc1[2], yc1[3],
    ]
}

#[cfg(not(target_os = "zkvm"))]
fn vk_to_raw(vk: &VerifyingKey<Bn254>) -> VerificationKeyRaw {
    VerificationKeyRaw {
        alpha_g1: g1_to_raw(&vk.alpha_g1),
        beta_g2: g2_to_raw(&vk.beta_g2),
        gamma_g2: g2_to_raw(&vk.gamma_g2),
        delta_g2: g2_to_raw(&vk.delta_g2),
        gamma_abc_g1: vk.gamma_abc_g1.iter().map(g1_to_raw).collect(),
    }
}

#[cfg(not(target_os = "zkvm"))]
fn proof_to_raw(proof: &Proof<Bn254>, public_inputs: &[Fr]) -> ProofWithInputsRaw {
    ProofWithInputsRaw {
        a: g1_to_raw(&proof.a),
        b: g2_to_raw(&proof.b),
        c: g1_to_raw(&proof.c),
        public_inputs: public_inputs.iter().map(fr_to_raw).collect(),
    }
}

#[cfg(not(target_os = "zkvm"))]
fn babyjub_fq_to_raw(x: &BabyJubFq) -> [u64; 4] {
    x.into_bigint().0
}

#[cfg(not(target_os = "zkvm"))]
fn babyjub_point_to_raw(p: &BabyJubProjective) -> BabyJubPointRaw {
    let a = p.into_affine();
    BabyJubPointRaw { x: babyjub_fq_to_raw(&a.x), y: babyjub_fq_to_raw(&a.y) }
}

#[cfg(not(target_os = "zkvm"))]
fn babyjub_encrypt(pk: &BabyJubProjective, msg: u64, nonce: BabyJubFr) -> (BabyJubProjective, BabyJubProjective) {
    let g = BabyJubProjective::generator();
    let m_point = g.mul_bigint(BabyJubFr::from(msg).into_bigint());
    let nonce_big = nonce.into_bigint();
    let c1 = g.mul_bigint(nonce_big);
    let c2 = m_point + pk.mul_bigint(nonce_big);
    (c1, c2)
}

#[cfg(not(target_os = "zkvm"))]
fn build_elgamal_sum_benchmark(
    num_sums: usize,
    rng: &mut ark_std::rand::rngs::ThreadRng,
) -> Result<ElGamalBenchmarkRaw, Box<dyn std::error::Error>> {
    let g = BabyJubProjective::generator();
    let sk_big = BabyJubFr::rand(rng).into_bigint();
    let pk = g.mul_bigint(sk_big);
    let poseidon_cfg = poseidon_config();
    let poseidon_seed = BabyJubFr::rand(rng);
    let mut poseidon_state = poseidon_seed;

    let mut sums = Vec::with_capacity(num_sums);

    for i in 0..num_sums {
        // Keep plaintexts small so the benchmark models practical tally sums.
        let m1 = ((i as u64 * 17 + 13) % 50) + 1;
        let m2 = ((i as u64 * 29 + 7) % 50) + 1;

        let r1 = BabyJubFr::rand(rng);
        let r2 = BabyJubFr::rand(rng);
        let (lhs_c1, lhs_c2) = babyjub_encrypt(&pk, m1, r1);
        let (rhs_c1, rhs_c2) = babyjub_encrypt(&pk, m2, r2);

        let expected_c1 = lhs_c1 + rhs_c1;
        let expected_c2 = lhs_c2 + rhs_c2;

        // Re-encryption blinder chain:
        // r_1 = Poseidon(seed), r_{i+1} = Poseidon(r_i)
        poseidon_state = poseidon_hash_scalar(&poseidon_cfg, &poseidon_state);
        let zero_c1 = g.mul_bigint(poseidon_state.into_bigint());
        let zero_c2 = pk.mul_bigint(poseidon_state.into_bigint());
        let reenc_c1 = expected_c1 + zero_c1;
        let reenc_c2 = expected_c2 + zero_c2;

        // Native consistency check: decrypt the expected homomorphic sum.
        let recovered = expected_c2 - expected_c1.mul_bigint(sk_big);
        let expected_plain = g.mul_bigint(BabyJubFr::from(m1 + m2).into_bigint());
        let recovered_affine = recovered.into_affine();
        let expected_affine = expected_plain.into_affine();
        if recovered_affine != expected_affine {
            return Err(format!("native BabyJubJub ElGamal check failed at case {}", i + 1).into());
        }

        // Native check: re-encryption preserves plaintext.
        let reenc_recovered = reenc_c2 - reenc_c1.mul_bigint(sk_big);
        if reenc_recovered.into_affine() != expected_affine {
            return Err(format!("native re-encryption check failed at case {}", i + 1).into());
        }

        sums.push(ElGamalSumCaseRaw {
            lhs: ElGamalCiphertextRaw {
                c1: babyjub_point_to_raw(&lhs_c1),
                c2: babyjub_point_to_raw(&lhs_c2),
            },
            rhs: ElGamalCiphertextRaw {
                c1: babyjub_point_to_raw(&rhs_c1),
                c2: babyjub_point_to_raw(&rhs_c2),
            },
            expected_sum: ElGamalCiphertextRaw {
                c1: babyjub_point_to_raw(&expected_c1),
                c2: babyjub_point_to_raw(&expected_c2),
            },
            reencrypted: ElGamalCiphertextRaw {
                c1: babyjub_point_to_raw(&reenc_c1),
                c2: babyjub_point_to_raw(&reenc_c2),
            },
        });
    }

    Ok(ElGamalBenchmarkRaw {
        public_key: babyjub_point_to_raw(&pk),
        poseidon_seed: scalar_to_raw(&poseidon_seed),
        sums,
    })
}

#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.num_proofs == 0 {
        return Err("--num-proofs must be >= 1".into());
    }

    let wasm_path = args.vectors_dir.join("mycircuit_js/mycircuit.wasm");
    let r1cs_path = args.vectors_dir.join("mycircuit.r1cs");
    let zkey_path = args.vectors_dir.join("test.zkey");
    ensure_exists(&wasm_path)?;
    ensure_exists(&r1cs_path)?;
    ensure_exists(&zkey_path)?;

    let t0 = Instant::now();
    let mut zkey_file = File::open(&zkey_path)?;
    let (params, _) = read_zkey(&mut zkey_file)?;
    let pvk = Groth16::<Bn254>::process_vk(&params.vk)?;
    let vk_raw = vk_to_raw(&params.vk);

    let mut rng = ark_std::rand::thread_rng();
    let mut proofs = Vec::with_capacity(args.num_proofs);

    for i in 0..args.num_proofs {
        let mut builder = CircomBuilder::new(CircomConfig::<Fr>::new(&wasm_path, &r1cs_path)?);
        let a = (i as u64) + 3;
        let b = (i as u64) + 11;
        builder.push_input("a", a);
        builder.push_input("b", b);

        let circom = builder.build()?;
        let public_inputs = circom
            .get_public_inputs()
            .ok_or_else(|| format!("missing public inputs for proof {}", i + 1))?;

        let proof = Groth16::<Bn254, CircomReduction>::prove(&params, circom, &mut rng)?;
        let verified = Groth16::<Bn254>::verify_with_processed_vk(&pvk, &public_inputs, &proof)?;
        if !verified {
            return Err(format!("native verification failed for proof {}", i + 1).into());
        }

        proofs.push(proof_to_raw(&proof, &public_inputs));
    }

    let elgamal = build_elgamal_sum_benchmark(args.num_sums, &mut rng)?;
    let batch = ProofBatchRaw { vk: vk_raw, proofs, elgamal };
    let encoded = encode_batch(&batch)?;

    if let Some(parent) = args.out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&args.out, encoded)?;

    println!(
        "Generated {} proofs + {} homomorphic sum/re-encryption cases into {} in {:?}",
        args.num_proofs,
        args.num_sums,
        args.out.display(),
        t0.elapsed()
    );
    Ok(())
}

#[cfg(target_os = "zkvm")]
fn main() {
    panic!("gen_input is host-only");
}
