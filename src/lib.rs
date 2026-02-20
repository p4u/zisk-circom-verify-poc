pub mod poseidon_chain;

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, SerializationError};

pub type FrRaw = [u64; 4];
pub type FqRaw = [u64; 4];
pub type G1Raw = [u64; 8];
pub type G2Raw = [u64; 16];

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct ProofWithInputsRaw {
    pub a: G1Raw,
    pub b: G2Raw,
    pub c: G1Raw,
    pub public_inputs: Vec<FrRaw>,
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct VerificationKeyRaw {
    pub alpha_g1: G1Raw,
    pub beta_g2: G2Raw,
    pub gamma_g2: G2Raw,
    pub delta_g2: G2Raw,
    pub gamma_abc_g1: Vec<G1Raw>,
}

#[derive(Clone, Copy, Debug, CanonicalSerialize, CanonicalDeserialize, PartialEq, Eq)]
pub struct BabyJubPointRaw {
    pub x: FqRaw,
    pub y: FqRaw,
}

#[derive(Clone, Copy, Debug, CanonicalSerialize, CanonicalDeserialize, PartialEq, Eq)]
pub struct ElGamalCiphertextRaw {
    pub c1: BabyJubPointRaw,
    pub c2: BabyJubPointRaw,
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct ElGamalSumCaseRaw {
    pub lhs: ElGamalCiphertextRaw,
    pub rhs: ElGamalCiphertextRaw,
    pub expected_sum: ElGamalCiphertextRaw,
    pub reencrypted: ElGamalCiphertextRaw,
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct ElGamalBenchmarkRaw {
    pub public_key: BabyJubPointRaw,
    pub poseidon_seed: FrRaw,
    pub sums: Vec<ElGamalSumCaseRaw>,
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct ProofBatchRaw {
    pub vk: VerificationKeyRaw,
    pub proofs: Vec<ProofWithInputsRaw>,
    pub elgamal: ElGamalBenchmarkRaw,
}

pub fn encode_batch(batch: &ProofBatchRaw) -> Result<Vec<u8>, SerializationError> {
    let mut data = Vec::new();
    batch.serialize_uncompressed(&mut data)?;
    Ok(data)
}

pub fn decode_batch(data: &[u8]) -> Result<ProofBatchRaw, SerializationError> {
    let mut bytes = data;
    ProofBatchRaw::deserialize_uncompressed(&mut bytes)
}
