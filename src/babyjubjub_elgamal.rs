use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_ed_on_bn254::Fr as BabyJubScalar;
use ark_ff::PrimeField;
use zisk_circom_verify_poc::{
    poseidon_chain::{poseidon_hash_scalar, raw_to_scalar},
    BabyJubPointRaw, ElGamalBenchmarkRaw, ElGamalSumCaseRaw, FqRaw,
};
use ziskos::syscalls::{syscall_arith256_mod, SyscallArith256ModParams};

const ZERO_FP: FqRaw = [0, 0, 0, 0];
const ONE_FP: FqRaw = [1, 0, 0, 0];
const TWO_FP: FqRaw = [2, 0, 0, 0];

// BabyJubJub base field modulus (BN254 scalar field Fr).
const FR_MODULUS: FqRaw = [
    4891460686036598785,
    2896914383306846353,
    13281191951274694749,
    3486998266802970665,
];
const FR_MODULUS_MINUS_ONE: FqRaw = [
    4891460686036598784,
    2896914383306846353,
    13281191951274694749,
    3486998266802970665,
];

// BabyJubJub twisted Edwards parameter:
// x^2 + y^2 = 1 + d*x^2*y^2
const D_BABYJUB: FqRaw = [
    8317069920829969523,
    2637067513619392553,
    8817998450223498849,
    1546350411002156736,
];

// Generator from arkworks `ed_on_bn254`.
const GENERATOR: BabyJubPointRaw = BabyJubPointRaw {
    x: [
        6472377509509295154,
        16410064374334370893,
        2108221045001065086,
        3138161842686642915,
    ],
    y: [
        14012664558248429087,
        3061340632283930986,
        10424967955126647670,
        3074388600315977886,
    ],
};

#[derive(Clone, Copy)]
struct ExtPoint {
    x: FqRaw,
    y: FqRaw,
    z: FqRaw,
    t: FqRaw,
}

#[inline(always)]
fn add_fp(x: &FqRaw, y: &FqRaw) -> FqRaw {
    let mut params =
        SyscallArith256ModParams { a: x, b: &ONE_FP, c: y, module: &FR_MODULUS, d: &mut [0u64; 4] };
    syscall_arith256_mod(&mut params);
    *params.d
}

#[inline(always)]
fn mul_fp(x: &FqRaw, y: &FqRaw) -> FqRaw {
    let mut params =
        SyscallArith256ModParams { a: x, b: y, c: &ZERO_FP, module: &FR_MODULUS, d: &mut [0u64; 4] };
    syscall_arith256_mod(&mut params);
    *params.d
}

#[inline(always)]
fn neg_fp(x: &FqRaw) -> FqRaw {
    let mut params = SyscallArith256ModParams {
        a: x,
        b: &FR_MODULUS_MINUS_ONE,
        c: &ZERO_FP,
        module: &FR_MODULUS,
        d: &mut [0u64; 4],
    };
    syscall_arith256_mod(&mut params);
    *params.d
}

#[inline(always)]
fn sub_fp(x: &FqRaw, y: &FqRaw) -> FqRaw {
    add_fp(x, &neg_fp(y))
}

#[inline(always)]
fn square_fp(x: &FqRaw) -> FqRaw {
    mul_fp(x, x)
}

#[inline(always)]
fn identity_ext() -> ExtPoint {
    ExtPoint { x: ZERO_FP, y: ONE_FP, z: ONE_FP, t: ZERO_FP }
}

#[inline(always)]
fn affine_to_ext(p: &BabyJubPointRaw) -> ExtPoint {
    ExtPoint { x: p.x, y: p.y, z: ONE_FP, t: mul_fp(&p.x, &p.y) }
}

#[inline(always)]
fn neg_affine(p: &BabyJubPointRaw) -> BabyJubPointRaw {
    BabyJubPointRaw { x: neg_fp(&p.x), y: p.y }
}

fn is_on_curve(p: &BabyJubPointRaw) -> bool {
    let x2 = square_fp(&p.x);
    let y2 = square_fp(&p.y);
    let lhs = add_fp(&x2, &y2);
    let rhs = add_fp(&ONE_FP, &mul_fp(&D_BABYJUB, &mul_fp(&x2, &y2)));
    lhs == rhs
}

fn add_ext(p: &ExtPoint, q: &ExtPoint) -> ExtPoint {
    // Complete extended-coordinate addition for twisted Edwards with a = 1.
    let a = mul_fp(&p.x, &q.x);
    let b = mul_fp(&p.y, &q.y);
    let c = mul_fp(&D_BABYJUB, &mul_fp(&p.t, &q.t));
    let d = mul_fp(&p.z, &q.z);
    let e = sub_fp(&sub_fp(&mul_fp(&add_fp(&p.x, &p.y), &add_fp(&q.x, &q.y)), &a), &b);
    let f = sub_fp(&d, &c);
    let g = add_fp(&d, &c);
    let h = sub_fp(&b, &a); // a = 1
    let x3 = mul_fp(&e, &f);
    let y3 = mul_fp(&g, &h);
    let t3 = mul_fp(&e, &h);
    let z3 = mul_fp(&f, &g);
    ExtPoint { x: x3, y: y3, z: z3, t: t3 }
}

fn dbl_ext(p: &ExtPoint) -> ExtPoint {
    // Extended-coordinate doubling for twisted Edwards with a = 1.
    let a = square_fp(&p.x);
    let b = square_fp(&p.y);
    let c = mul_fp(&TWO_FP, &square_fp(&p.z));
    let d = a;
    let e = sub_fp(&sub_fp(&square_fp(&add_fp(&p.x, &p.y)), &a), &b);
    let g = add_fp(&d, &b);
    let f = sub_fp(&g, &c);
    let h = sub_fp(&d, &b);
    let x3 = mul_fp(&e, &f);
    let y3 = mul_fp(&g, &h);
    let t3 = mul_fp(&e, &h);
    let z3 = mul_fp(&f, &g);
    ExtPoint { x: x3, y: y3, z: z3, t: t3 }
}

#[inline(always)]
fn add_affine_affine(p: &BabyJubPointRaw, q: &BabyJubPointRaw) -> ExtPoint {
    add_ext(&affine_to_ext(p), &affine_to_ext(q))
}

#[inline(always)]
fn ext_eq_affine(p: &ExtPoint, q: &BabyJubPointRaw) -> bool {
    mul_fp(&p.x, &ONE_FP) == mul_fp(&q.x, &p.z) && mul_fp(&p.y, &ONE_FP) == mul_fp(&q.y, &p.z)
}

#[inline(always)]
fn ext_eq_ext(p: &ExtPoint, q: &ExtPoint) -> bool {
    mul_fp(&p.x, &q.z) == mul_fp(&q.x, &p.z) && mul_fp(&p.y, &q.z) == mul_fp(&q.y, &p.z)
}

fn scalar_mul_affine(base: &BabyJubPointRaw, scalar: &FqRaw) -> ExtPoint {
    let mut acc = identity_ext();
    let b = affine_to_ext(base);
    for i in (0..4).rev() {
        let limb = scalar[i];
        for j in (0..64).rev() {
            acc = dbl_ext(&acc);
            if ((limb >> j) & 1) == 1 {
                acc = add_ext(&acc, &b);
            }
        }
    }
    acc
}

fn scalar_mul_pair_same_scalar(
    base1: &BabyJubPointRaw,
    base2: &BabyJubPointRaw,
    scalar: &FqRaw,
) -> (ExtPoint, ExtPoint) {
    let mut q1 = identity_ext();
    let mut q2 = identity_ext();
    let b1 = affine_to_ext(base1);
    let b2 = affine_to_ext(base2);

    for i in (0..4).rev() {
        let limb = scalar[i];
        for j in (0..64).rev() {
            q1 = dbl_ext(&q1);
            q2 = dbl_ext(&q2);
            if ((limb >> j) & 1) == 1 {
                q1 = add_ext(&q1, &b1);
                q2 = add_ext(&q2, &b2);
            }
        }
    }

    (q1, q2)
}

fn verify_homomorphic_sum_case(case: &ElGamalSumCaseRaw) -> bool {
    if !is_on_curve(&case.lhs.c1)
        || !is_on_curve(&case.lhs.c2)
        || !is_on_curve(&case.rhs.c1)
        || !is_on_curve(&case.rhs.c2)
        || !is_on_curve(&case.expected_sum.c1)
        || !is_on_curve(&case.expected_sum.c2)
    {
        return false;
    }

    let c1_sum = add_affine_affine(&case.lhs.c1, &case.rhs.c1);
    let c2_sum = add_affine_affine(&case.lhs.c2, &case.rhs.c2);
    ext_eq_affine(&c1_sum, &case.expected_sum.c1) && ext_eq_affine(&c2_sum, &case.expected_sum.c2)
}

fn verify_reencryption_case(
    case: &ElGamalSumCaseRaw,
    public_key: &BabyJubPointRaw,
    blind: &FqRaw,
) -> bool {
    if !is_on_curve(public_key) || !is_on_curve(&case.reencrypted.c1) || !is_on_curve(&case.reencrypted.c2) {
        return false;
    }

    // delta = reencrypted - sum
    let delta1 = add_affine_affine(&case.reencrypted.c1, &neg_affine(&case.expected_sum.c1));
    let delta2 = add_affine_affine(&case.reencrypted.c2, &neg_affine(&case.expected_sum.c2));

    // Expected encryption of zero: (r*G, r*PK)
    let (zero_c1, zero_c2) = scalar_mul_pair_same_scalar(&GENERATOR, public_key, blind);
    ext_eq_ext(&delta1, &zero_c1) && ext_eq_ext(&delta2, &zero_c2)
}

pub fn verify_elgamal_benchmark(
    bench: &ElGamalBenchmarkRaw,
    poseidon_cfg: &PoseidonConfig<BabyJubScalar>,
) -> (usize, usize) {
    let mut valid_sums = 0usize;
    let mut valid_reenc = 0usize;

    let mut state = raw_to_scalar(&bench.poseidon_seed);
    for case in &bench.sums {
        if verify_homomorphic_sum_case(case) {
            valid_sums += 1;
        }

        state = poseidon_hash_scalar(poseidon_cfg, &state);
        let blind = state.into_bigint().0;
        if verify_reencryption_case(case, &bench.public_key, &blind) {
            valid_reenc += 1;
        }
    }

    (valid_sums, valid_reenc)
}

#[allow(dead_code)]
fn _self_check_generator() -> bool {
    // Sanity guard to detect constant/field mismatches.
    is_on_curve(&GENERATOR)
        && ext_eq_ext(
            &scalar_mul_affine(&GENERATOR, &ONE_FP),
            &affine_to_ext(&GENERATOR),
        )
}
