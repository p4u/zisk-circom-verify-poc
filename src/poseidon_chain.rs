use ark_crypto_primitives::sponge::{
    poseidon::{traits::find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge},
    CryptographicSponge, FieldBasedCryptographicSponge,
};
use ark_ed_on_bn254::Fr as BabyJubScalar;
use ark_ff::{BigInt, PrimeField};
use crate::FrRaw;

const POSEIDON_RATE: usize = 2;
const POSEIDON_CAPACITY: usize = 1;
const POSEIDON_ALPHA: u64 = 5;
const POSEIDON_FULL_ROUNDS: usize = 8;
const POSEIDON_PARTIAL_ROUNDS: usize = 57;
const POSEIDON_SKIP_MATRICES: u64 = 0;

pub fn poseidon_config() -> PoseidonConfig<BabyJubScalar> {
    let (ark, mds) = find_poseidon_ark_and_mds::<BabyJubScalar>(
        BabyJubScalar::MODULUS_BIT_SIZE as u64,
        POSEIDON_RATE,
        POSEIDON_FULL_ROUNDS as u64,
        POSEIDON_PARTIAL_ROUNDS as u64,
        POSEIDON_SKIP_MATRICES,
    );
    PoseidonConfig::new(
        POSEIDON_FULL_ROUNDS,
        POSEIDON_PARTIAL_ROUNDS,
        POSEIDON_ALPHA,
        mds,
        ark,
        POSEIDON_RATE,
        POSEIDON_CAPACITY,
    )
}

#[inline(always)]
pub fn raw_to_scalar(raw: &FrRaw) -> BabyJubScalar {
    BabyJubScalar::from(BigInt::<4>(*raw))
}

#[inline(always)]
pub fn scalar_to_raw(x: &BabyJubScalar) -> FrRaw {
    x.into_bigint().0
}

pub fn poseidon_hash_scalar(
    cfg: &PoseidonConfig<BabyJubScalar>,
    x: &BabyJubScalar,
) -> BabyJubScalar {
    let mut sponge = PoseidonSponge::new(cfg);
    sponge.absorb(x);
    sponge.squeeze_native_field_elements(1)[0]
}
