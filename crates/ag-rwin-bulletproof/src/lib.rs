use ag_crypto::{
    CryptoError, GROTH_DET_TWEAK_BOUND, SessionId, point_from_scalar, point_to_compressed,
    scalar_from_bytes, tagged_hash,
};
use ag_rwin_core::{
    BULLETPROOF_MIMC_ROUNDS, GrothDetRwinWitnessMaterial, derive_groth_det_witness_material,
    validate_groth_det_ell,
};
use ark_bulletproofs::{
    BulletproofGens, PedersenGens,
    r1cs::{ConstraintSystem, LinearCombination, R1CSProof, Variable},
};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, Field, PrimeField};
#[cfg(test)]
use ark_secp256k1::Fr as SecpScalar;
use ark_secp256k1::{Affine as SecpAffine, Fq as SecpBase};
use ark_secq256k1::Affine as BpAffine;
#[cfg(test)]
use k256::{AffinePoint, EncodedPoint, elliptic_curve::sec1::FromEncodedPoint};
use k256::{ProjectivePoint, Scalar, elliptic_curve::sec1::ToEncodedPoint};
use merlin::Transcript;
use once_cell::sync::Lazy;
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Instant,
};
use thiserror::Error;

const GROTH_DET_TRANSCRIPT_LABEL: &[u8] = b"AG/RWin/BulletproofGrothDet";
pub type BulletproofField = <BpAffine as AffineRepr>::ScalarField;

static BULLETPROOF_ROUND_CONSTANTS_FIELD: Lazy<[BulletproofField; BULLETPROOF_MIMC_ROUNDS]> =
    Lazy::new(|| {
        std::array::from_fn(|index| {
            BulletproofField::from_be_bytes_mod_order(&tagged_hash(
                b"AG/BP/PointMiMC/round",
                &(index as u32).to_be_bytes(),
            ))
        })
    });
static BULLETPROOF_GENS_CACHE: Lazy<Mutex<HashMap<usize, Arc<BulletproofGens<BpAffine>>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Error)]
pub enum BulletproofRwinError {
    #[error("crypto failure: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid point encoding")]
    InvalidPoint,
    #[error("invalid scalar encoding")]
    InvalidScalar,
    #[error("pf relation failure: {0}")]
    Core(String),
    #[error("r1cs failure: {0}")]
    R1cs(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BulletproofGrothDetProof {
    pub proof: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct BulletproofGrothDetInput {
    pub sid: SessionId,
    pub ell: u8,
    pub pk_d: ProjectivePoint,
    pub sk_d: Scalar,
    pub y_win_point: ProjectivePoint,
    pub y_win_requires_reduction: bool,
    pub material: GrothDetRwinWitnessMaterial,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GrothDetRelationTiming {
    pub bits_and_selectors_ms: f64,
    pub bits_and_selectors_muls: usize,
    pub tweak_scan_ms: f64,
    pub tweak_scan_muls: usize,
    pub valid_point_ms: f64,
    pub valid_point_muls: usize,
    pub pk_check_ms: f64,
    pub pk_check_muls: usize,
    pub shared_point_hash_ms: f64,
    pub shared_point_hash_muls: usize,
    pub ywin_public_ms: f64,
    pub ywin_public_muls: usize,
    pub total_ms: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GrothDetProveTiming {
    pub input_ms: f64,
    pub transcript_init_ms: f64,
    pub relation: GrothDetRelationTiming,
    pub gens_ms: f64,
    pub prove_ms: f64,
    pub serialize_ms: f64,
    pub total_ms: f64,
    pub multiplier_count: usize,
    pub padded_multiplier_count: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct GrothDetVerifyTiming {
    pub parse_ms: f64,
    pub transcript_init_ms: f64,
    pub relation: GrothDetRelationTiming,
    pub gens_ms: f64,
    pub verify_ms: f64,
    pub total_ms: f64,
    pub multiplier_count: usize,
    pub padded_multiplier_count: usize,
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn pad_be(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let start = out.len().saturating_sub(bytes.len());
    out[start..start + bytes.len()].copy_from_slice(bytes);
    out
}

fn bp_field_from_secp_base(value: &SecpBase) -> BulletproofField {
    BulletproofField::from_be_bytes_mod_order(&value.into_bigint().to_bytes_be())
}

#[cfg(test)]
fn secp_base_from_bp_field(value: &BulletproofField) -> SecpBase {
    SecpBase::from_be_bytes_mod_order(&value.into_bigint().to_bytes_be())
}

#[cfg(test)]
fn secp_scalar_from_k256(value: &Scalar) -> SecpScalar {
    SecpScalar::from_be_bytes_mod_order(&value.to_bytes())
}

#[cfg(test)]
fn k256_scalar_from_secp_scalar(value: &SecpScalar) -> Result<Scalar, BulletproofRwinError> {
    let bytes = pad_be(&value.into_bigint().to_bytes_be());
    scalar_from_bytes(bytes).map_err(|_| BulletproofRwinError::InvalidScalar)
}

fn ark_secp_point_from_k256(point: &ProjectivePoint) -> Result<SecpAffine, BulletproofRwinError> {
    let encoded = point.to_affine().to_encoded_point(false);
    let bytes = encoded.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(BulletproofRwinError::InvalidPoint);
    }
    let x = SecpBase::from_be_bytes_mod_order(&bytes[1..33]);
    let y = SecpBase::from_be_bytes_mod_order(&bytes[33..65]);
    Ok(SecpAffine::new(x, y))
}

#[cfg(test)]
fn k256_point_from_ark_secp(point: &SecpAffine) -> Result<ProjectivePoint, BulletproofRwinError> {
    let Some((x, y)) = point.xy() else {
        return Err(BulletproofRwinError::InvalidPoint);
    };
    let x = pad_be(&x.into_bigint().to_bytes_be());
    let y = pad_be(&y.into_bigint().to_bytes_be());
    let encoded = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), true);
    let affine = Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&encoded))
        .ok_or(BulletproofRwinError::InvalidPoint)?;
    Ok(ProjectivePoint::from(affine))
}

fn constant_lc(value: BulletproofField) -> LinearCombination<BulletproofField> {
    value.into()
}

#[cfg(test)]
fn on_curve_gadget<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    x_var: Variable<BulletproofField>,
    y_var: Variable<BulletproofField>,
) {
    let x_lc: LinearCombination<BulletproofField> = x_var.into();
    let y_lc: LinearCombination<BulletproofField> = y_var.into();
    let (_, _, x_sq) = cs.multiply(x_lc.clone(), x_lc.clone());
    let (_, _, x_cube) = cs.multiply(x_sq.into(), x_lc);
    let (_, _, y_sq) = cs.multiply(y_lc.clone(), y_lc);
    let y_sq_lc: LinearCombination<BulletproofField> = y_sq.into();
    let x_cube_lc: LinearCombination<BulletproofField> = x_cube.into();
    cs.constrain(y_sq_lc - x_cube_lc - constant_lc(BulletproofField::from(7u64)));
}

#[derive(Clone, Debug)]
enum BitVar {
    Constant(bool),
    Witness {
        var: Variable<BulletproofField>,
        value: Option<bool>,
    },
}

#[derive(Clone, Debug)]
struct FieldVar {
    lc: LinearCombination<BulletproofField>,
    value: Option<BulletproofField>,
}

#[derive(Clone, Debug)]
struct NonZeroAffineVar {
    x: FieldVar,
    y: FieldVar,
}

pub const DEFAULT_FIXED_BASE_WINDOW_BITS: usize = 3;
pub const DEFAULT_VARIABLE_BASE_WINDOW_BITS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrothDetRelationConfig {
    pub fixed_base_window_bits: usize,
    pub variable_base_window_bits: usize,
}

impl Default for GrothDetRelationConfig {
    fn default() -> Self {
        Self {
            fixed_base_window_bits: DEFAULT_FIXED_BASE_WINDOW_BITS,
            variable_base_window_bits: DEFAULT_VARIABLE_BASE_WINDOW_BITS,
        }
    }
}

impl FieldVar {
    fn constant(value: BulletproofField) -> Self {
        Self {
            lc: constant_lc(value),
            value: Some(value),
        }
    }

    fn from_var(var: Variable<BulletproofField>, value: Option<BulletproofField>) -> Self {
        Self {
            lc: var.into(),
            value,
        }
    }

    fn add(&self, other: &Self) -> Self {
        Self {
            lc: self.lc.clone() + other.lc.clone(),
            value: self.value.zip(other.value).map(|(a, b)| a + b),
        }
    }

    fn sub(&self, other: &Self) -> Self {
        Self {
            lc: self.lc.clone() - other.lc.clone(),
            value: self.value.zip(other.value).map(|(a, b)| a - b),
        }
    }

    fn mul_const(&self, constant: BulletproofField) -> Self {
        Self {
            lc: self.lc.clone() * constant,
            value: self.value.map(|value| value * constant),
        }
    }

    fn double(&self) -> Self {
        self.mul_const(BulletproofField::from(2u64))
    }

    fn square<CS: ConstraintSystem<BulletproofField>>(&self, cs: &mut CS) -> Self {
        self.mul(cs, self)
    }

    fn mul<CS: ConstraintSystem<BulletproofField>>(&self, cs: &mut CS, other: &Self) -> Self {
        let (_, _, out) = cs.multiply(self.lc.clone(), other.lc.clone());
        Self::from_var(out, self.value.zip(other.value).map(|(a, b)| a * b))
    }

    fn constrain_equal<CS: ConstraintSystem<BulletproofField>>(&self, cs: &mut CS, other: &Self) {
        cs.constrain(self.lc.clone() - other.lc.clone());
    }

    fn select<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        bit: &BitVar,
        when_true: &Self,
        when_false: &Self,
    ) -> Self {
        match bit {
            BitVar::Constant(true) => return when_true.clone(),
            BitVar::Constant(false) => return when_false.clone(),
            BitVar::Witness { .. } => {}
        }
        let diff = when_true.sub(when_false);
        let (_, _, product) = cs.multiply(bit.lc(), diff.lc.clone());
        let product_var = Self::from_var(
            product,
            bit.value().and_then(|value| {
                diff.value
                    .map(|diff| if value { diff } else { BulletproofField::ZERO })
            }),
        );
        when_false.add(&product_var)
    }
}

impl BitVar {
    fn constant(value: bool) -> Self {
        Self::Constant(value)
    }

    fn value(&self) -> Option<bool> {
        match self {
            Self::Constant(value) => Some(*value),
            Self::Witness { value, .. } => *value,
        }
    }

    fn lc(&self) -> LinearCombination<BulletproofField> {
        match self {
            Self::Constant(true) => constant_lc(BulletproofField::ONE),
            Self::Constant(false) => constant_lc(BulletproofField::ZERO),
            Self::Witness { var, .. } => (*var).into(),
        }
    }

    fn as_field(&self) -> FieldVar {
        FieldVar {
            lc: self.lc(),
            value: self.value().map(|value| {
                if value {
                    BulletproofField::ONE
                } else {
                    BulletproofField::ZERO
                }
            }),
        }
    }
}

impl NonZeroAffineVar {
    fn from_k256(point: &ProjectivePoint) -> Result<Self, BulletproofRwinError> {
        let affine = ark_secp_point_from_k256(point)?;
        let (x, y) = affine.xy().ok_or(BulletproofRwinError::InvalidPoint)?;
        Ok(Self {
            x: FieldVar::constant(bp_field_from_secp_base(x)),
            y: FieldVar::constant(bp_field_from_secp_base(y)),
        })
    }

    #[cfg(test)]
    fn allocate_witness<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        point: Option<&ProjectivePoint>,
    ) -> Result<Self, BulletproofRwinError> {
        let (point, x_var, y_var) = Self::allocate_coordinates(cs, point)?;
        on_curve_gadget(cs, x_var, y_var);
        Ok(point)
    }

    fn allocate_witness_known_on_curve<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        point: Option<&ProjectivePoint>,
    ) -> Result<Self, BulletproofRwinError> {
        let (point, _, _) = Self::allocate_coordinates(cs, point)?;
        Ok(point)
    }

    fn allocate_coordinates<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        point: Option<&ProjectivePoint>,
    ) -> Result<(Self, Variable<BulletproofField>, Variable<BulletproofField>), BulletproofRwinError>
    {
        let assignment = match point {
            Some(point) => {
                let affine = ark_secp_point_from_k256(point)?;
                let (x, y) = affine.xy().ok_or(BulletproofRwinError::InvalidPoint)?;
                Some((bp_field_from_secp_base(x), bp_field_from_secp_base(y)))
            }
            None => None,
        };
        let x_var = cs
            .allocate(assignment.map(|(x, _)| x))
            .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
        let y_var = cs
            .allocate(assignment.map(|(_, y)| y))
            .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
        let point = Self {
            x: FieldVar::from_var(x_var, assignment.map(|(x, _)| x)),
            y: FieldVar::from_var(y_var, assignment.map(|(_, y)| y)),
        };
        Ok((point, x_var, y_var))
    }

    fn select<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        bit: &BitVar,
        when_true: &Self,
        when_false: &Self,
    ) -> Self {
        Self {
            x: FieldVar::select(cs, bit, &when_true.x, &when_false.x),
            y: FieldVar::select(cs, bit, &when_true.y, &when_false.y),
        }
    }

    fn add_gated<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        lhs: &Self,
        rhs: &Self,
        enabled: &BitVar,
    ) -> Result<Self, BulletproofRwinError> {
        let assignment = match (
            enabled.value(),
            lhs.x.value,
            lhs.y.value,
            rhs.x.value,
            rhs.y.value,
        ) {
            (Some(false), _, _, _, _) => Some((
                BulletproofField::ZERO,
                BulletproofField::ZERO,
                BulletproofField::ZERO,
            )),
            (Some(true), Some(x1), Some(y1), Some(x2), Some(y2)) => {
                let dx = x2 - x1;
                let dy = y2 - y1;
                let lambda = dy
                    * dx.inverse().ok_or_else(|| {
                        BulletproofRwinError::R1cs(
                            "exceptional affine addition in scalar multiplication".into(),
                        )
                    })?;
                let x3 = lambda.square() - x1 - x2;
                let y3 = lambda * (x1 - x3) - y1;
                Some((lambda, x3, y3))
            }
            _ => None,
        };

        let lambda = allocate_field(cs, assignment.map(|(lambda, _, _)| lambda))?;
        let x_out = allocate_field(cs, assignment.map(|(_, x, _)| x))?;
        let y_out = allocate_field(cs, assignment.map(|(_, _, y)| y))?;

        let dx = rhs.x.sub(&lhs.x);
        let dy = rhs.y.sub(&lhs.y);
        let slope_relation = lambda.mul(cs, &dx).sub(&dy);
        constrain_zero_if(cs, enabled, slope_relation.lc);

        let lambda_sq = lambda.square(cs);
        let x_relation = x_out.sub(&lambda_sq.sub(&lhs.x).sub(&rhs.x));
        constrain_zero_if(cs, enabled, x_relation.lc);

        let y_relation = y_out.sub(&lambda.mul(cs, &lhs.x.sub(&x_out)).sub(&lhs.y));
        constrain_zero_if(cs, enabled, y_relation.lc);

        Ok(Self { x: x_out, y: y_out })
    }

    fn double<CS: ConstraintSystem<BulletproofField>>(
        &self,
        cs: &mut CS,
    ) -> Result<Self, BulletproofRwinError> {
        let assignment = match (self.x.value, self.y.value) {
            (Some(x), Some(y)) => {
                let denominator = y.double();
                let lambda = x.square()
                    * BulletproofField::from(3u64)
                    * denominator.inverse().ok_or_else(|| {
                        BulletproofRwinError::R1cs(
                            "exceptional affine doubling in scalar multiplication".into(),
                        )
                    })?;
                let x3 = lambda.square() - x.double();
                let y3 = lambda * (x - x3) - y;
                Some((lambda, x3, y3))
            }
            _ => None,
        };

        let lambda = allocate_field(cs, assignment.map(|(lambda, _, _)| lambda))?;
        let x_out = allocate_field(cs, assignment.map(|(_, x, _)| x))?;
        let y_out = allocate_field(cs, assignment.map(|(_, _, y)| y))?;

        let x_sq = self.x.square(cs);
        lambda
            .mul(cs, &self.y.double())
            .constrain_equal(cs, &x_sq.mul_const(BulletproofField::from(3u64)));

        let lambda_sq = lambda.square(cs);
        x_out.constrain_equal(cs, &lambda_sq.sub(&self.x.double()));
        let y_expected = lambda.mul(cs, &self.x.sub(&x_out)).sub(&self.y);
        y_out.constrain_equal(cs, &y_expected);

        Ok(Self { x: x_out, y: y_out })
    }
}

fn allocate_bit<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    value: Option<bool>,
) -> Result<BitVar, BulletproofRwinError> {
    let assigned = value.map(|value| {
        if value {
            BulletproofField::ONE
        } else {
            BulletproofField::ZERO
        }
    });
    let var = cs
        .allocate(assigned)
        .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
    let var_lc: LinearCombination<BulletproofField> = var.into();
    let (_, _, out) = cs.multiply(var_lc.clone(), var_lc - constant_lc(BulletproofField::ONE));
    let out_lc: LinearCombination<BulletproofField> = out.into();
    cs.constrain(out_lc);
    Ok(BitVar::Witness { var, value })
}

fn scalar_bits_le(scalar: &Scalar) -> Vec<bool> {
    let bytes = scalar.to_bytes();
    let mut bits = Vec::with_capacity(256);
    for byte in bytes.iter().rev() {
        for shift in 0..8 {
            bits.push(((byte >> shift) & 1) == 1);
        }
    }
    bits
}

#[cfg(test)]
fn fixed_base_mul_affine<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    base: &ProjectivePoint,
    bits: &[BitVar],
) -> Result<(NonZeroAffineVar, BitVar), BulletproofRwinError> {
    fixed_base_mul_affine_with_window(cs, base, bits, DEFAULT_FIXED_BASE_WINDOW_BITS)
}

fn validate_scalar_window_bits(window_bits: usize) -> Result<(), BulletproofRwinError> {
    if (1..=5).contains(&window_bits) {
        Ok(())
    } else {
        Err(BulletproofRwinError::R1cs(
            "scalar multiplication window size must be in 1..=5".into(),
        ))
    }
}

fn select_point_from_table<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    table: &[NonZeroAffineVar],
    window_bits: &[BitVar],
) -> NonZeroAffineVar {
    debug_assert_eq!(table.len(), 1usize << window_bits.len());
    let mut level = table.to_vec();
    for bit in window_bits {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(NonZeroAffineVar::select(cs, bit, &pair[1], &pair[0]));
        }
        level = next;
    }
    debug_assert_eq!(level.len(), 1);
    level.pop().expect("non-empty selection tree")
}

fn any_bit_set<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    bits: &[BitVar],
) -> Result<BitVar, BulletproofRwinError> {
    let mut nonzero = BitVar::constant(false);
    for bit in bits {
        nonzero = or_bits(cs, &nonzero, bit)?;
    }
    Ok(nonzero)
}

fn fixed_base_mul_affine_with_window<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    base: &ProjectivePoint,
    bits: &[BitVar],
    window_bits: usize,
) -> Result<(NonZeroAffineVar, BitVar), BulletproofRwinError> {
    validate_scalar_window_bits(window_bits)?;
    let mut accumulator = NonZeroAffineVar::from_k256(base)?;
    if bits.is_empty() {
        return Ok((accumulator, BitVar::constant(false)));
    }

    let mut window_base = *base;
    let mut started = BitVar::constant(false);
    for window in bits.chunks(window_bits) {
        let table_len = 1usize << window.len();
        let mut table = Vec::with_capacity(table_len);
        let mut multiple = window_base;
        let default = NonZeroAffineVar::from_k256(&window_base)?;
        table.push(default.clone());
        for _digit in 1..table_len {
            table.push(NonZeroAffineVar::from_k256(&multiple)?);
            multiple += window_base;
        }

        let selected = select_point_from_table(cs, &table, window);
        let window_nonzero = any_bit_set(cs, window)?;

        let add_enabled = and_bits(cs, &started, &window_nonzero);
        let added = NonZeroAffineVar::add_gated(cs, &accumulator, &selected, &add_enabled)?;
        let initialized_or_kept =
            NonZeroAffineVar::select(cs, &window_nonzero, &selected, &accumulator);
        accumulator = NonZeroAffineVar::select(cs, &add_enabled, &added, &initialized_or_kept);
        started = or_bits(cs, &started, &window_nonzero)?;

        for _ in 0..window.len() {
            window_base = window_base + window_base;
        }
    }

    Ok((accumulator, started))
}

#[cfg(test)]
fn nonzero_base_mul_affine<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    base: &NonZeroAffineVar,
    bits: &[BitVar],
) -> Result<(NonZeroAffineVar, BitVar), BulletproofRwinError> {
    nonzero_base_mul_windowed_affine(cs, base, bits, DEFAULT_VARIABLE_BASE_WINDOW_BITS)
}

fn nonzero_base_mul_windowed_affine<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    base: &NonZeroAffineVar,
    bits: &[BitVar],
    window_bits: usize,
) -> Result<(NonZeroAffineVar, BitVar), BulletproofRwinError> {
    validate_scalar_window_bits(window_bits)?;
    let mut accumulator = base.clone();
    let mut started = BitVar::constant(false);

    if bits.is_empty() {
        return Ok((accumulator, started));
    }

    let table_len = 1usize << window_bits;
    let mut table = Vec::with_capacity(table_len);
    table.push(base.clone());
    table.push(base.clone());
    let mut multiple = if table_len > 2 {
        base.double(cs)?
    } else {
        base.clone()
    };
    if table_len > 2 {
        table.push(multiple.clone());
    }
    for _digit in 3..table_len {
        multiple = NonZeroAffineVar::add_gated(cs, &multiple, base, &BitVar::constant(true))?;
        table.push(multiple.clone());
    }

    let chunks = bits.chunks(window_bits).collect::<Vec<_>>();
    let mut first = true;
    for window in chunks.into_iter().rev() {
        if first {
            first = false;
        } else {
            for _ in 0..window.len() {
                accumulator = accumulator.double(cs)?;
            }
        }

        let selected = if window.len() == window_bits {
            select_point_from_table(cs, &table, window)
        } else {
            select_point_from_table(cs, &table[..(1usize << window.len())], window)
        };
        let window_nonzero = any_bit_set(cs, window)?;

        let add_enabled = and_bits(cs, &started, &window_nonzero);
        let added = NonZeroAffineVar::add_gated(cs, &accumulator, &selected, &add_enabled)?;
        let initialized_or_kept =
            NonZeroAffineVar::select(cs, &window_nonzero, &selected, &accumulator);
        accumulator = NonZeroAffineVar::select(cs, &add_enabled, &added, &initialized_or_kept);
        started = or_bits(cs, &started, &window_nonzero)?;
    }
    Ok((accumulator, started))
}

const SECP_SCALAR_ORDER_MINUS_ONE_BYTES: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x40,
];

const SECP_SCALAR_ORDER_BYTES: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const SECP_BASE_MINUS_SCALAR_ORDER_MINUS_ONE_BYTES: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x45, 0x51, 0x23, 0x19, 0x50, 0xb7, 0x5f, 0xc4, 0x40, 0x2d, 0xa1, 0x72, 0x2f, 0xc9, 0xba, 0xed,
];

fn bp_field_from_bytes(bytes: &[u8; 32]) -> BulletproofField {
    BulletproofField::from_be_bytes_mod_order(bytes)
}

fn bulletproof_round_constants() -> [BulletproofField; BULLETPROOF_MIMC_ROUNDS] {
    *BULLETPROOF_ROUND_CONSTANTS_FIELD
}

fn bulletproof_gens_for_capacity(capacity: usize) -> Arc<BulletproofGens<BpAffine>> {
    let mut cache = BULLETPROOF_GENS_CACHE
        .lock()
        .expect("bulletproof gens cache poisoned");
    Arc::clone(
        cache
            .entry(capacity)
            .or_insert_with(|| Arc::new(BulletproofGens::<BpAffine>::new(capacity, 1))),
    )
}

pub fn bulletproof_bucket_size(multiplier_count: usize) -> usize {
    multiplier_count.max(1).next_power_of_two()
}

fn allocate_field<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    value: Option<BulletproofField>,
) -> Result<FieldVar, BulletproofRwinError> {
    let var = cs
        .allocate(value)
        .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
    Ok(FieldVar::from_var(var, value))
}

fn field_from_bits_le(bits: &[BitVar]) -> FieldVar {
    let mut coefficient = BulletproofField::ONE;
    let mut lc = constant_lc(BulletproofField::ZERO);
    let mut value = Some(BulletproofField::ZERO);
    for bit in bits {
        lc = lc + bit.lc() * coefficient;
        value = value.zip(bit.value()).map(
            |(acc, bit_value)| {
                if bit_value { acc + coefficient } else { acc }
            },
        );
        coefficient = coefficient.double();
    }
    FieldVar { lc, value }
}

fn constrain_bits_leq_constant<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    bits_le: &[BitVar],
    constant_be_bytes: &[u8; 32],
) -> Result<(), BulletproofRwinError> {
    let mut constant_bits_be = Vec::with_capacity(256);
    for byte in constant_be_bytes {
        for shift in (0..8).rev() {
            constant_bits_be.push(((byte >> shift) & 1) == 1);
        }
    }

    let mut eq = FieldVar::constant(BulletproofField::ONE);
    for (bit, constant_bit) in bits_le.iter().rev().zip(constant_bits_be) {
        let bit_var = bit.as_field();
        if !constant_bit {
            let violation = eq.mul(cs, &bit_var);
            cs.constrain(violation.lc);
            let one_minus_bit = FieldVar::constant(BulletproofField::ONE).sub(&bit_var);
            eq = eq.mul(cs, &one_minus_bit);
        } else {
            eq = eq.mul(cs, &bit_var);
        }
    }
    Ok(())
}

fn constrain_bits_leq_constant_if<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    enabled: &BitVar,
    bits_le: &[BitVar],
    constant_be_bytes: &[u8; 32],
) -> Result<(), BulletproofRwinError> {
    let mut constant_bits_be = Vec::with_capacity(256);
    for byte in constant_be_bytes {
        for shift in (0..8).rev() {
            constant_bits_be.push(((byte >> shift) & 1) == 1);
        }
    }

    let mut eq = enabled.as_field();
    for (bit, constant_bit) in bits_le.iter().rev().zip(constant_bits_be) {
        let bit_var = bit.as_field();
        if !constant_bit {
            let violation = eq.mul(cs, &bit_var);
            cs.constrain(violation.lc);
            let one_minus_bit = FieldVar::constant(BulletproofField::ONE).sub(&bit_var);
            eq = eq.mul(cs, &one_minus_bit);
        } else {
            eq = eq.mul(cs, &bit_var);
        }
    }
    Ok(())
}

fn bp_field_to_bytes(value: &BulletproofField) -> [u8; 32] {
    pad_be(&value.into_bigint().to_bytes_be())
}

fn hash_requires_scalar_reduction(hash_value: &BulletproofField) -> bool {
    bp_field_to_bytes(hash_value) >= SECP_SCALAR_ORDER_BYTES
}

fn native_packed_index_field(target_bit_values: &[u8]) -> BulletproofField {
    target_bit_values
        .iter()
        .fold(BulletproofField::ZERO, |acc, bit| {
            acc.double()
                + if *bit == 1 {
                    BulletproofField::ONE
                } else {
                    BulletproofField::ZERO
                }
        })
}

fn native_mimc_hash_fields_with_iv(
    iv: BulletproofField,
    message: &[BulletproofField],
) -> BulletproofField {
    let mut state = iv;
    for element in message {
        state += element;
        for constant in BULLETPROOF_ROUND_CONSTANTS_FIELD.iter() {
            let t = state + constant;
            let t2 = t.square();
            let t4 = t2.square();
            state = t4 * t;
        }
    }
    for constant in BULLETPROOF_ROUND_CONSTANTS_FIELD.iter() {
        let t = state + constant;
        let t2 = t.square();
        let t4 = t2.square();
        state = t4 * t;
    }
    state
}

fn native_groth_det_witness_hash_value(
    sid: &SessionId,
    ell: u8,
    target_bit_values: &[u8],
    shared_point: &ProjectivePoint,
) -> Result<BulletproofField, BulletproofRwinError> {
    let shared_affine = ark_secp_point_from_k256(shared_point)?;
    let (x, y) = shared_affine
        .xy()
        .ok_or(BulletproofRwinError::InvalidPoint)?;
    let (sid_lo, sid_hi) = session_id_halves(sid);
    let two_pow_128 = BulletproofField::from(2u64).pow([128]);
    let field_message = vec![
        BulletproofField::from_be_bytes_mod_order(&sid_lo),
        BulletproofField::from_be_bytes_mod_order(&sid_hi),
        native_packed_index_field(target_bit_values)
            + BulletproofField::from(ell as u64) * two_pow_128,
        bp_field_from_secp_base(x),
        bp_field_from_secp_base(y),
    ];
    Ok(native_mimc_hash_fields_with_iv(
        BulletproofField::from(ag_rwin_core::BULLETPROOF_POINT_MIMC_DOMAIN),
        &field_message,
    ))
}

fn session_id_halves(sid: &SessionId) -> ([u8; 16], [u8; 16]) {
    let mut sid_lo = [0u8; 16];
    let mut sid_hi = [0u8; 16];
    sid_lo.copy_from_slice(&sid[..16]);
    sid_hi.copy_from_slice(&sid[16..]);
    (sid_lo, sid_hi)
}

fn mimc_permute_gadget<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    mut state: FieldVar,
    round_constants: &[BulletproofField; BULLETPROOF_MIMC_ROUNDS],
) -> FieldVar {
    for constant in round_constants {
        let t = state.add(&FieldVar::constant(*constant));
        let t2 = t.mul(cs, &t);
        let t4 = t2.mul(cs, &t2);
        state = t4.mul(cs, &t);
    }
    state
}

fn mimc_hash_gadget<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    message: &[FieldVar],
    round_constants: &[BulletproofField; BULLETPROOF_MIMC_ROUNDS],
) -> FieldVar {
    mimc_hash_gadget_with_iv(
        cs,
        BulletproofField::from(ag_rwin_core::BULLETPROOF_POINT_MIMC_DOMAIN),
        message,
        round_constants,
    )
}

fn mimc_hash_gadget_with_iv<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    iv: BulletproofField,
    message: &[FieldVar],
    round_constants: &[BulletproofField; BULLETPROOF_MIMC_ROUNDS],
) -> FieldVar {
    let mut state = FieldVar::constant(iv);
    for element in message {
        state = state.add(element);
        state = mimc_permute_gadget(cs, state, round_constants);
    }
    mimc_permute_gadget(cs, state, round_constants)
}

fn packed_index_gadget(target_bits: &[BitVar]) -> FieldVar {
    target_bits
        .iter()
        .fold(FieldVar::constant(BulletproofField::ZERO), |acc, bit| {
            acc.double().add(&bit.as_field())
        })
}

fn groth_det_witness_hash_gadget<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    sid: &SessionId,
    ell: u8,
    target_bits: &[BitVar],
    shared_point: &NonZeroAffineVar,
    round_constants: &[BulletproofField; BULLETPROOF_MIMC_ROUNDS],
) -> FieldVar {
    let (sid_lo, sid_hi) = session_id_halves(sid);
    let two_pow_128 = BulletproofField::from(2u64).pow([128]);
    let message = vec![
        FieldVar::constant(BulletproofField::from_be_bytes_mod_order(&sid_lo)),
        FieldVar::constant(BulletproofField::from_be_bytes_mod_order(&sid_hi)),
        packed_index_gadget(target_bits)
            .add(&FieldVar::constant(BulletproofField::from(ell as u64)).mul_const(two_pow_128)),
        shared_point.x.clone(),
        shared_point.y.clone(),
    ];
    mimc_hash_gadget(cs, &message, round_constants)
}

fn append_groth_det_statement_to_transcript(
    transcript: &mut Transcript,
    sid: &SessionId,
    ell: u8,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
) {
    transcript.append_message(b"sid", sid);
    transcript.append_message(b"ell", &[ell]);
    transcript.append_message(b"hg_scheme", b"groth_det_t128_v1");
    transcript.append_message(b"tweak_bound", &[GROTH_DET_TWEAK_BOUND as u8]);
    transcript.append_message(b"pk_d", &point_to_compressed(pk_d));
    transcript.append_message(b"y_win", &point_to_compressed(y_win_point));
}

fn groth_det_statement_transcript(
    sid: &SessionId,
    ell: u8,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
) -> Transcript {
    let mut transcript = Transcript::new(GROTH_DET_TRANSCRIPT_LABEL);
    append_groth_det_statement_to_transcript(&mut transcript, sid, ell, pk_d, y_win_point);
    transcript
}

fn target_bit_values_from_bytes(
    target_bits: &[u8],
    ell: u8,
) -> Result<Vec<u8>, BulletproofRwinError> {
    let width = (ell as usize).div_ceil(8);
    if target_bits.len() != width {
        return Err(BulletproofRwinError::Core(
            "invalid target bit width".into(),
        ));
    }
    if !ell.is_multiple_of(8) {
        let used = ell % 8;
        let mask = (1u8 << used) - 1;
        if target_bits[0] & !mask != 0 {
            return Err(BulletproofRwinError::Core(
                "non-canonical target bits".into(),
            ));
        }
    }
    let padding = width * 8 - ell as usize;
    Ok((padding..width * 8)
        .map(|absolute| {
            let byte = absolute / 8;
            let bit_in_byte = 7 - (absolute % 8);
            (target_bits[byte] >> bit_in_byte) & 1
        })
        .collect())
}

fn allocate_target_bits<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    target_bits: &[u8],
    ell: u8,
    witness_available: bool,
) -> Result<Vec<BitVar>, BulletproofRwinError> {
    target_bit_values_from_bytes(target_bits, ell)?
        .into_iter()
        .map(|bit| allocate_bit(cs, witness_available.then_some(bit == 1)))
        .collect()
}

fn groth_det_verifier_material(ell: u8) -> GrothDetRwinWitnessMaterial {
    GrothDetRwinWitnessMaterial {
        ell: ell as u16,
        hg_scheme: ag_crypto::HgScheme::GrothDetSecp256k1T128V1,
        target_bits: vec![0u8; (ell as usize).div_ceil(8)],
        guess_be_32: [0u8; 32],
        mapped_point: ag_crypto::PointBytes::compressed(&ProjectivePoint::GENERATOR),
        selected_tweak: 0,
        invalid_roots: vec![[0u8; 32]; GROTH_DET_TWEAK_BOUND as usize],
        valid_z: [0u8; 32],
        shared_point: ag_crypto::PointBytes::compressed(&ProjectivePoint::GENERATOR),
        y_win_scalar: Scalar::ONE.to_bytes().into(),
        y_win_point: ag_crypto::PointBytes::compressed(&ProjectivePoint::GENERATOR),
    }
}

fn groth_det_verifier_input(
    sid: &SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
) -> BulletproofGrothDetInput {
    BulletproofGrothDetInput {
        sid: *sid,
        ell,
        pk_d: *pk_d,
        sk_d: Scalar::ONE,
        y_win_point: *y_win_point,
        y_win_requires_reduction: false,
        material: groth_det_verifier_material(ell),
    }
}

pub fn build_groth_det_input(
    sid: &SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    sk_d: &Scalar,
    target_bits: &[u8],
) -> Result<BulletproofGrothDetInput, BulletproofRwinError> {
    validate_groth_det_ell(ell as u16)
        .map_err(|err| BulletproofRwinError::Core(err.to_string()))?;
    let material = derive_groth_det_witness_material(sid, sk_d, target_bits, ell as u16)
        .map_err(|err| BulletproofRwinError::Core(err.to_string()))?;
    let shared_point = material.shared_point.decode()?;
    let target_bit_values = target_bit_values_from_bytes(&material.target_bits, ell)?;
    let y_win_hash =
        native_groth_det_witness_hash_value(sid, ell, &target_bit_values, &shared_point)?;
    let y_win_requires_reduction = hash_requires_scalar_reduction(&y_win_hash);
    if point_from_scalar(sk_d) != *pk_d {
        return Err(BulletproofRwinError::Core(
            "public dealer key does not match witness".into(),
        ));
    }
    let y_win_scalar = scalar_from_bytes(material.y_win_scalar)
        .map_err(|_| BulletproofRwinError::InvalidScalar)?;
    if point_from_scalar(&y_win_scalar) != *y_win_point {
        return Err(BulletproofRwinError::Core(
            "public winning point does not match witness".into(),
        ));
    }
    Ok(BulletproofGrothDetInput {
        sid: *sid,
        ell,
        pk_d: *pk_d,
        sk_d: *sk_d,
        y_win_point: *y_win_point,
        y_win_requires_reduction,
        material,
    })
}

fn bit_as_field(bit: &BitVar) -> FieldVar {
    bit.as_field()
}

fn constrain_zero_if<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    enabled: &BitVar,
    relation: LinearCombination<BulletproofField>,
) {
    match enabled {
        BitVar::Constant(true) => cs.constrain(relation),
        BitVar::Constant(false) => {}
        BitVar::Witness { .. } => {
            let (_, _, out) = cs.multiply(enabled.lc(), relation);
            let out_lc: LinearCombination<BulletproofField> = out.into();
            cs.constrain(out_lc);
        }
    }
}

fn and_bits<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    lhs: &BitVar,
    rhs: &BitVar,
) -> BitVar {
    match (lhs, rhs) {
        (BitVar::Constant(false), _) | (_, BitVar::Constant(false)) => {
            return BitVar::constant(false);
        }
        (BitVar::Constant(true), _) => return rhs.clone(),
        (_, BitVar::Constant(true)) => return lhs.clone(),
        (BitVar::Witness { .. }, BitVar::Witness { .. }) => {}
    }

    let (_, _, out) = cs.multiply(lhs.lc(), rhs.lc());
    BitVar::Witness {
        var: out,
        value: lhs.value().zip(rhs.value()).map(|(a, b)| a && b),
    }
}

fn or_bits<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    lhs: &BitVar,
    rhs: &BitVar,
) -> Result<BitVar, BulletproofRwinError> {
    match (lhs, rhs) {
        (BitVar::Constant(true), _) | (_, BitVar::Constant(true)) => {
            return Ok(BitVar::constant(true));
        }
        (BitVar::Constant(false), _) => return Ok(rhs.clone()),
        (_, BitVar::Constant(false)) => return Ok(lhs.clone()),
        (BitVar::Witness { .. }, BitVar::Witness { .. }) => {}
    }

    let out = allocate_bit(cs, lhs.value().zip(rhs.value()).map(|(a, b)| a || b))?;
    let (_, _, product) = cs.multiply(lhs.lc(), rhs.lc());
    let product_var = FieldVar::from_var(
        product,
        lhs.value().zip(rhs.value()).map(|(a, b)| {
            if a && b {
                BulletproofField::ONE
            } else {
                BulletproofField::ZERO
            }
        }),
    );
    let expected = bit_as_field(lhs).add(&bit_as_field(rhs)).sub(&product_var);
    bit_as_field(&out).constrain_equal(cs, &expected);
    Ok(out)
}

fn build_groth_det_relation<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    input: &BulletproofGrothDetInput,
    witness_available: bool,
) -> Result<(), BulletproofRwinError> {
    build_groth_det_relation_profiled_with_config(
        cs,
        input,
        witness_available,
        GrothDetRelationConfig::default(),
        None,
    )
}

fn build_groth_det_relation_profiled<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    input: &BulletproofGrothDetInput,
    witness_available: bool,
    timing: Option<&mut GrothDetRelationTiming>,
) -> Result<(), BulletproofRwinError> {
    build_groth_det_relation_profiled_with_config(
        cs,
        input,
        witness_available,
        GrothDetRelationConfig::default(),
        timing,
    )
}

fn build_groth_det_relation_profiled_with_config<CS: ConstraintSystem<BulletproofField>>(
    cs: &mut CS,
    input: &BulletproofGrothDetInput,
    witness_available: bool,
    config: GrothDetRelationConfig,
    mut timing: Option<&mut GrothDetRelationTiming>,
) -> Result<(), BulletproofRwinError> {
    validate_scalar_window_bits(config.fixed_base_window_bits)?;
    validate_scalar_window_bits(config.variable_base_window_bits)?;
    let total_start = Instant::now();
    let round_constants = bulletproof_round_constants();

    let stage_start = Instant::now();
    let muls_before = cs.multipliers_len();
    let target_bits = allocate_target_bits(
        cs,
        input.material.target_bits.as_slice(),
        input.ell,
        witness_available,
    )?;
    let m_field = packed_index_gadget(&target_bits);

    let selectors: Vec<_> = (0..GROTH_DET_TWEAK_BOUND as usize)
        .map(|index| {
            allocate_bit(
                cs,
                witness_available.then_some(index == input.material.selected_tweak as usize),
            )
        })
        .collect::<Result<_, _>>()?;
    let selector_sum = selectors
        .iter()
        .fold(FieldVar::constant(BulletproofField::ZERO), |acc, bit| {
            acc.add(&bit_as_field(bit))
        });
    selector_sum.constrain_equal(cs, &FieldVar::constant(BulletproofField::ONE));

    let mut prefix_flags =
        vec![FieldVar::constant(BulletproofField::ZERO); GROTH_DET_TWEAK_BOUND as usize];
    let mut suffix = FieldVar::constant(BulletproofField::ZERO);
    for index in (0..GROTH_DET_TWEAK_BOUND as usize).rev() {
        prefix_flags[index] = suffix.clone();
        suffix = suffix.add(&bit_as_field(&selectors[index]));
    }
    if let Some(profile) = timing.as_mut() {
        profile.bits_and_selectors_ms = elapsed_ms(stage_start);
        profile.bits_and_selectors_muls = cs.multipliers_len() - muls_before;
    }

    let stage_start = Instant::now();
    let muls_before = cs.multipliers_len();
    let t_const = BulletproofField::from(GROTH_DET_TWEAK_BOUND as u64);
    let mut chosen_x = FieldVar::constant(BulletproofField::ZERO);
    let invalid_roots: Vec<_> = input
        .material
        .invalid_roots
        .iter()
        .map(|bytes| allocate_field(cs, witness_available.then_some(bp_field_from_bytes(bytes))))
        .collect::<Result<_, _>>()?;

    for index in 0..GROTH_DET_TWEAK_BOUND as usize {
        let x_i = m_field
            .mul_const(t_const)
            .add(&FieldVar::constant(BulletproofField::from(index as u64)));
        let x_sq = x_i.square(cs);
        let x_cube = x_sq.mul(cs, &x_i);
        let rhs_i = x_cube.add(&FieldVar::constant(BulletproofField::from(7u64)));

        let selector_term = FieldVar::select(
            cs,
            &selectors[index],
            &x_i,
            &FieldVar::constant(BulletproofField::ZERO),
        );
        chosen_x = chosen_x.add(&selector_term);

        let invalid_sq = invalid_roots[index].square(cs);
        let invalid_relation = invalid_sq.add(&rhs_i);
        let gated_invalid = prefix_flags[index].mul(cs, &invalid_relation);
        gated_invalid.constrain_equal(cs, &FieldVar::constant(BulletproofField::ZERO));
    }
    if let Some(profile) = timing.as_mut() {
        profile.tweak_scan_ms = elapsed_ms(stage_start);
        profile.tweak_scan_muls = cs.multipliers_len() - muls_before;
    }

    let stage_start = Instant::now();
    let muls_before = cs.multipliers_len();
    let mapped_point_native = input
        .material
        .mapped_point
        .decode()
        .map_err(BulletproofRwinError::Crypto)?;
    let valid_z = allocate_field(
        cs,
        witness_available.then_some(bp_field_from_bytes(&input.material.valid_z)),
    )?;
    let valid_y_witness = if witness_available {
        let affine = ark_secp_point_from_k256(&mapped_point_native)?;
        let (_, y) = affine.xy().ok_or(BulletproofRwinError::InvalidPoint)?;
        Some(bp_field_from_secp_base(y))
    } else {
        None
    };
    let valid_y = allocate_field(cs, valid_y_witness)?;
    valid_z.square(cs).constrain_equal(cs, &valid_y);
    let chosen_rhs = chosen_x
        .square(cs)
        .mul(cs, &chosen_x)
        .add(&FieldVar::constant(BulletproofField::from(7u64)));
    valid_y.square(cs).constrain_equal(cs, &chosen_rhs);
    let mapped_point = NonZeroAffineVar::allocate_witness_known_on_curve(
        cs,
        if witness_available {
            Some(&mapped_point_native)
        } else {
            None
        },
    )?;
    chosen_x.constrain_equal(cs, &mapped_point.x);
    valid_y.constrain_equal(cs, &mapped_point.y);
    if let Some(profile) = timing.as_mut() {
        profile.valid_point_ms = elapsed_ms(stage_start);
        profile.valid_point_muls = cs.multipliers_len() - muls_before;
    }

    let stage_start = Instant::now();
    let muls_before = cs.multipliers_len();
    let sk_bits: Vec<_> = scalar_bits_le(&input.sk_d)
        .into_iter()
        .map(|bit| allocate_bit(cs, witness_available.then_some(bit)))
        .collect::<Result<_, _>>()?;
    constrain_bits_leq_constant(cs, &sk_bits, &SECP_SCALAR_ORDER_MINUS_ONE_BYTES)?;

    let (pk_calc, pk_started) = fixed_base_mul_affine_with_window(
        cs,
        &ProjectivePoint::GENERATOR,
        &sk_bits,
        config.fixed_base_window_bits,
    )?;
    bit_as_field(&pk_started).constrain_equal(cs, &FieldVar::constant(BulletproofField::ONE));
    let pk_public = NonZeroAffineVar::from_k256(&input.pk_d)?;
    pk_calc.x.constrain_equal(cs, &pk_public.x);
    pk_calc.y.constrain_equal(cs, &pk_public.y);
    if let Some(profile) = timing.as_mut() {
        profile.pk_check_ms = elapsed_ms(stage_start);
        profile.pk_check_muls = cs.multipliers_len() - muls_before;
    }

    let stage_start = Instant::now();
    let muls_before = cs.multipliers_len();
    let (shared_point, shared_started) = nonzero_base_mul_windowed_affine(
        cs,
        &mapped_point,
        &sk_bits,
        config.variable_base_window_bits,
    )?;
    bit_as_field(&shared_started).constrain_equal(cs, &FieldVar::constant(BulletproofField::ONE));
    let y_win_hash = groth_det_witness_hash_gadget(
        cs,
        &input.sid,
        input.ell,
        &target_bits,
        &shared_point,
        &round_constants,
    );
    if let Some(profile) = timing.as_mut() {
        profile.shared_point_hash_ms = elapsed_ms(stage_start);
        profile.shared_point_hash_muls = cs.multipliers_len() - muls_before;
    }

    let stage_start = Instant::now();
    let muls_before = cs.multipliers_len();
    let y_win_scalar = scalar_from_bytes(input.material.y_win_scalar)
        .map_err(|_| BulletproofRwinError::InvalidScalar)?;
    let y_win_bits: Vec<_> = scalar_bits_le(&y_win_scalar)
        .into_iter()
        .map(|bit| allocate_bit(cs, witness_available.then_some(bit)))
        .collect::<Result<_, _>>()?;
    constrain_bits_leq_constant(cs, &y_win_bits, &SECP_SCALAR_ORDER_MINUS_ONE_BYTES)?;
    let reduce_bit = allocate_bit(
        cs,
        witness_available.then_some(input.y_win_requires_reduction),
    )?;
    constrain_bits_leq_constant_if(
        cs,
        &reduce_bit,
        &y_win_bits,
        &SECP_BASE_MINUS_SCALAR_ORDER_MINUS_ONE_BYTES,
    )?;
    let y_win_field = field_from_bits_le(&y_win_bits);
    let n_term = FieldVar::select(
        cs,
        &reduce_bit,
        &FieldVar::constant(bp_field_from_bytes(&SECP_SCALAR_ORDER_BYTES)),
        &FieldVar::constant(BulletproofField::ZERO),
    );
    y_win_hash.constrain_equal(cs, &y_win_field.add(&n_term));

    let (y_calc, y_started) = fixed_base_mul_affine_with_window(
        cs,
        &ProjectivePoint::GENERATOR,
        &y_win_bits,
        config.fixed_base_window_bits,
    )?;
    bit_as_field(&y_started).constrain_equal(cs, &FieldVar::constant(BulletproofField::ONE));
    let y_public = NonZeroAffineVar::from_k256(&input.y_win_point)?;
    y_calc.x.constrain_equal(cs, &y_public.x);
    y_calc.y.constrain_equal(cs, &y_public.y);
    if let Some(profile) = timing.as_mut() {
        profile.ywin_public_ms = elapsed_ms(stage_start);
        profile.ywin_public_muls = cs.multipliers_len() - muls_before;
        profile.total_ms = elapsed_ms(total_start);
    }

    Ok(())
}

pub fn prove_bulletproof_groth_det(
    sid: &SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    sk_d: &Scalar,
    target_bits: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<BulletproofGrothDetProof, BulletproofRwinError> {
    let input = build_groth_det_input(sid, pk_d, y_win_point, ell, sk_d, target_bits)?;
    let pc_gens = PedersenGens::<BpAffine>::default();
    let mut prover = ark_bulletproofs::r1cs::Prover::new(
        &pc_gens,
        groth_det_statement_transcript(&input.sid, input.ell, &input.pk_d, &input.y_win_point),
    );
    build_groth_det_relation(&mut prover, &input, true)?;
    let bp_gens = bulletproof_gens_for_capacity(bulletproof_bucket_size(prover.multipliers_len()));
    let proof = prover
        .prove(rng, bp_gens.as_ref())
        .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
    Ok(BulletproofGrothDetProof {
        proof: proof
            .to_bytes()
            .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?,
    })
}

pub fn profile_bulletproof_groth_det(
    sid: &SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    sk_d: &Scalar,
    target_bits: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<(BulletproofGrothDetProof, GrothDetProveTiming), BulletproofRwinError> {
    let total_start = Instant::now();

    let stage_start = Instant::now();
    let input = build_groth_det_input(sid, pk_d, y_win_point, ell, sk_d, target_bits)?;
    let input_ms = elapsed_ms(stage_start);

    let stage_start = Instant::now();
    let pc_gens = PedersenGens::<BpAffine>::default();
    let mut prover = ark_bulletproofs::r1cs::Prover::new(
        &pc_gens,
        groth_det_statement_transcript(&input.sid, input.ell, &input.pk_d, &input.y_win_point),
    );
    let transcript_init_ms = elapsed_ms(stage_start);

    let mut relation = GrothDetRelationTiming::default();
    build_groth_det_relation_profiled(&mut prover, &input, true, Some(&mut relation))?;
    let multiplier_count = prover.multipliers_len();
    let padded_multiplier_count = bulletproof_bucket_size(multiplier_count);

    let stage_start = Instant::now();
    let bp_gens = bulletproof_gens_for_capacity(padded_multiplier_count);
    let gens_ms = elapsed_ms(stage_start);

    let stage_start = Instant::now();
    let proof = prover
        .prove(rng, bp_gens.as_ref())
        .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
    let prove_ms = elapsed_ms(stage_start);

    let stage_start = Instant::now();
    let proof = BulletproofGrothDetProof {
        proof: proof
            .to_bytes()
            .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?,
    };
    let serialize_ms = elapsed_ms(stage_start);

    Ok((
        proof,
        GrothDetProveTiming {
            input_ms,
            transcript_init_ms,
            relation,
            gens_ms,
            prove_ms,
            serialize_ms,
            total_ms: elapsed_ms(total_start),
            multiplier_count,
            padded_multiplier_count,
        },
    ))
}

pub fn groth_det_relation_multiplier_count(
    sid: &SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    sk_d: &Scalar,
    target_bits: &[u8],
) -> Result<usize, BulletproofRwinError> {
    let input = build_groth_det_input(sid, pk_d, y_win_point, ell, sk_d, target_bits)?;
    let pc_gens = PedersenGens::<BpAffine>::default();
    let mut prover = ark_bulletproofs::r1cs::Prover::new(
        &pc_gens,
        groth_det_statement_transcript(&input.sid, input.ell, &input.pk_d, &input.y_win_point),
    );
    build_groth_det_relation(&mut prover, &input, true)?;
    Ok(prover.multipliers_len())
}

pub fn groth_det_relation_multiplier_count_with_config(
    sid: &SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    sk_d: &Scalar,
    target_bits: &[u8],
    config: GrothDetRelationConfig,
) -> Result<usize, BulletproofRwinError> {
    let input = build_groth_det_input(sid, pk_d, y_win_point, ell, sk_d, target_bits)?;
    let pc_gens = PedersenGens::<BpAffine>::default();
    let mut prover = ark_bulletproofs::r1cs::Prover::new(
        &pc_gens,
        groth_det_statement_transcript(&input.sid, input.ell, &input.pk_d, &input.y_win_point),
    );
    build_groth_det_relation_profiled_with_config(&mut prover, &input, true, config, None)?;
    Ok(prover.multipliers_len())
}

pub fn verify_bulletproof_groth_det(
    sid: &SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    proof: &BulletproofGrothDetProof,
) -> Result<bool, BulletproofRwinError> {
    validate_groth_det_ell(ell as u16)
        .map_err(|err| BulletproofRwinError::Core(err.to_string()))?;
    let input = groth_det_verifier_input(sid, pk_d, y_win_point, ell);
    let parsed = R1CSProof::<BpAffine>::from_bytes(&proof.proof)
        .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
    let pc_gens = PedersenGens::<BpAffine>::default();
    let mut verifier = ark_bulletproofs::r1cs::Verifier::<BpAffine, _>::new(
        groth_det_statement_transcript(&input.sid, input.ell, &input.pk_d, &input.y_win_point),
    );
    build_groth_det_relation(&mut verifier, &input, false)?;
    let bp_gens =
        bulletproof_gens_for_capacity(bulletproof_bucket_size(verifier.multipliers_len()));
    verifier
        .verify(&parsed, &pc_gens, bp_gens.as_ref())
        .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
    Ok(true)
}

pub fn profile_verify_bulletproof_groth_det(
    sid: &SessionId,
    pk_d: &ProjectivePoint,
    y_win_point: &ProjectivePoint,
    ell: u8,
    proof: &BulletproofGrothDetProof,
) -> Result<GrothDetVerifyTiming, BulletproofRwinError> {
    let total_start = Instant::now();

    let stage_start = Instant::now();
    validate_groth_det_ell(ell as u16)
        .map_err(|err| BulletproofRwinError::Core(err.to_string()))?;
    let input = groth_det_verifier_input(sid, pk_d, y_win_point, ell);
    let parsed = R1CSProof::<BpAffine>::from_bytes(&proof.proof)
        .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
    let parse_ms = elapsed_ms(stage_start);

    let stage_start = Instant::now();
    let pc_gens = PedersenGens::<BpAffine>::default();
    let mut verifier = ark_bulletproofs::r1cs::Verifier::<BpAffine, _>::new(
        groth_det_statement_transcript(&input.sid, input.ell, &input.pk_d, &input.y_win_point),
    );
    let transcript_init_ms = elapsed_ms(stage_start);

    let mut relation = GrothDetRelationTiming::default();
    build_groth_det_relation_profiled(&mut verifier, &input, false, Some(&mut relation))?;
    let multiplier_count = verifier.multipliers_len();
    let padded_multiplier_count = bulletproof_bucket_size(multiplier_count);

    let stage_start = Instant::now();
    let bp_gens = bulletproof_gens_for_capacity(padded_multiplier_count);
    let gens_ms = elapsed_ms(stage_start);

    let stage_start = Instant::now();
    verifier
        .verify(&parsed, &pc_gens, bp_gens.as_ref())
        .map_err(|err| BulletproofRwinError::R1cs(format!("{err:?}")))?;
    let verify_ms = elapsed_ms(stage_start);

    Ok(GrothDetVerifyTiming {
        parse_ms,
        transcript_init_ms,
        relation,
        gens_ms,
        verify_ms,
        total_ms: elapsed_ms(total_start),
        multiplier_count,
        padded_multiplier_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ag_crypto::{fixed_width_bits, sample_scalar, tagged_hash};
    use ark_bulletproofs::{
        BulletproofGens, PedersenGens,
        r1cs::{ConstraintSystem, Prover, R1CSError, R1CSProof, Verifier},
    };
    use ark_ff::UniformRand;
    use merlin::Transcript;
    use rand_core::OsRng;

    fn allocate_scalar_bits<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        scalar: &Scalar,
        witness_available: bool,
    ) -> Vec<BitVar> {
        scalar_bits_le(scalar)
            .into_iter()
            .map(|bit| allocate_bit(cs, witness_available.then_some(bit)).unwrap())
            .collect()
    }

    fn allocate_bool_bits<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        bits: &[bool],
        witness_available: bool,
    ) -> Vec<BitVar> {
        bits.iter()
            .copied()
            .map(|bit| allocate_bit(cs, witness_available.then_some(bit)).unwrap())
            .collect()
    }

    fn constrain_affine_matches_point<CS: ConstraintSystem<BulletproofField>>(
        cs: &mut CS,
        affine: &NonZeroAffineVar,
        point: &ProjectivePoint,
    ) {
        let expected_affine = ark_secp_point_from_k256(point).unwrap();
        let (x, y) = expected_affine.xy().unwrap();
        affine
            .x
            .constrain_equal(cs, &FieldVar::constant(bp_field_from_secp_base(x)));
        affine
            .y
            .constrain_equal(cs, &FieldVar::constant(bp_field_from_secp_base(y)));
    }

    fn constrain_bit_true<CS: ConstraintSystem<BulletproofField>>(cs: &mut CS, bit: &BitVar) {
        bit_as_field(bit).constrain_equal(cs, &FieldVar::constant(BulletproofField::ONE));
    }

    fn prove_on_curve_public_point(
        point: &ProjectivePoint,
    ) -> Result<(R1CSProof<BpAffine>, Vec<BpAffine>), R1CSError> {
        let mut rng = OsRng;
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(8, 1);
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/TestOnCurve"));

        let ark_point = ark_secp_point_from_k256(point).unwrap();
        let (x, y) = ark_point.xy().unwrap();
        let x_blind = BulletproofField::rand(&mut rng);
        let y_blind = BulletproofField::rand(&mut rng);
        let (x_commitment, x_var) = prover.commit(bp_field_from_secp_base(x), x_blind);
        let (y_commitment, y_var) = prover.commit(bp_field_from_secp_base(y), y_blind);
        on_curve_gadget(&mut prover, x_var, y_var);
        let proof = prover.prove(&mut rng, &bp_gens)?;
        Ok((proof, vec![x_commitment, y_commitment]))
    }

    fn verify_on_curve_public_point(
        proof: &R1CSProof<BpAffine>,
        commitments: &[BpAffine],
    ) -> Result<(), R1CSError> {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(8, 1);
        let mut verifier = Verifier::<BpAffine, _>::new(Transcript::new(b"AG/BP/TestOnCurve"));
        let x_var = verifier.commit(commitments[0]);
        let y_var = verifier.commit(commitments[1]);
        on_curve_gadget(&mut verifier, x_var, y_var);
        verifier.verify(proof, &pc_gens, &bp_gens)
    }

    fn prove_fixed_base_public_key(scalar: &Scalar) -> Result<R1CSProof<BpAffine>, R1CSError> {
        let mut rng = OsRng;
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 16, 1);
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/FixedBase"));

        let bits = allocate_scalar_bits(&mut prover, scalar, true);
        let (result_affine, started) =
            fixed_base_mul_affine(&mut prover, &ProjectivePoint::GENERATOR, &bits).unwrap();
        constrain_bit_true(&mut prover, &started);
        constrain_affine_matches_point(&mut prover, &result_affine, &point_from_scalar(scalar));
        prover.prove(&mut rng, &bp_gens)
    }

    fn prove_short_fixed_base_public_point(
        bits: &[bool],
        expected: &ProjectivePoint,
    ) -> Result<R1CSProof<BpAffine>, R1CSError> {
        let mut rng = OsRng;
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 12, 1);
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/ShortFixedBase"));

        let bits = allocate_bool_bits(&mut prover, bits, true);
        let (result_affine, started) =
            fixed_base_mul_affine(&mut prover, &ProjectivePoint::GENERATOR, &bits).unwrap();
        constrain_bit_true(&mut prover, &started);
        constrain_affine_matches_point(&mut prover, &result_affine, expected);
        prover.prove(&mut rng, &bp_gens)
    }

    fn verify_short_fixed_base_public_point(
        bit_count: usize,
        expected: &ProjectivePoint,
        proof: &R1CSProof<BpAffine>,
    ) -> Result<(), R1CSError> {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 12, 1);
        let mut verifier = Verifier::<BpAffine, _>::new(Transcript::new(b"AG/BP/ShortFixedBase"));

        let bits = allocate_bool_bits(&mut verifier, &vec![false; bit_count], false);
        let (result_affine, started) =
            fixed_base_mul_affine(&mut verifier, &ProjectivePoint::GENERATOR, &bits).unwrap();
        constrain_bit_true(&mut verifier, &started);
        constrain_affine_matches_point(&mut verifier, &result_affine, expected);
        verifier.verify(proof, &pc_gens, &bp_gens)
    }

    fn verify_fixed_base_public_key(
        scalar: &Scalar,
        proof: &R1CSProof<BpAffine>,
    ) -> Result<(), R1CSError> {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 16, 1);
        let mut verifier = Verifier::<BpAffine, _>::new(Transcript::new(b"AG/BP/FixedBase"));

        let bits = allocate_scalar_bits(&mut verifier, scalar, false);
        let (result_affine, started) =
            fixed_base_mul_affine(&mut verifier, &ProjectivePoint::GENERATOR, &bits).unwrap();
        constrain_bit_true(&mut verifier, &started);
        constrain_affine_matches_point(&mut verifier, &result_affine, &point_from_scalar(scalar));
        verifier.verify(proof, &pc_gens, &bp_gens)
    }

    fn prove_hidden_base_mul_public_point(
        scalar: &Scalar,
        base_point: &ProjectivePoint,
    ) -> Result<R1CSProof<BpAffine>, R1CSError> {
        let mut rng = OsRng;
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 16, 1);
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/VarBase"));

        let bits = allocate_scalar_bits(&mut prover, scalar, true);
        let base = NonZeroAffineVar::allocate_witness(&mut prover, Some(base_point)).unwrap();
        let (result_affine, started) = nonzero_base_mul_affine(&mut prover, &base, &bits).unwrap();
        constrain_bit_true(&mut prover, &started);

        constrain_affine_matches_point(&mut prover, &result_affine, &(*base_point * *scalar));
        prover.prove(&mut rng, &bp_gens)
    }

    fn prove_short_hidden_base_public_point(
        bits: &[bool],
        base_point: &ProjectivePoint,
        expected: &ProjectivePoint,
    ) -> Result<R1CSProof<BpAffine>, R1CSError> {
        let mut rng = OsRng;
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 13, 1);
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/ShortVarBase"));

        let bits = allocate_bool_bits(&mut prover, bits, true);
        let base = NonZeroAffineVar::allocate_witness(&mut prover, Some(base_point)).unwrap();
        let (result_affine, started) =
            nonzero_base_mul_windowed_affine(&mut prover, &base, &bits, 3).unwrap();
        constrain_bit_true(&mut prover, &started);
        constrain_affine_matches_point(&mut prover, &result_affine, expected);
        prover.prove(&mut rng, &bp_gens)
    }

    fn verify_short_hidden_base_public_point(
        bit_count: usize,
        expected: &ProjectivePoint,
        proof: &R1CSProof<BpAffine>,
    ) -> Result<(), R1CSError> {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 13, 1);
        let mut verifier = Verifier::<BpAffine, _>::new(Transcript::new(b"AG/BP/ShortVarBase"));

        let bits = allocate_bool_bits(&mut verifier, &vec![false; bit_count], false);
        let base = NonZeroAffineVar::allocate_witness(&mut verifier, None).unwrap();
        let (result_affine, started) =
            nonzero_base_mul_windowed_affine(&mut verifier, &base, &bits, 3).unwrap();
        constrain_bit_true(&mut verifier, &started);
        constrain_affine_matches_point(&mut verifier, &result_affine, expected);
        verifier.verify(proof, &pc_gens, &bp_gens)
    }

    fn assert_verification_fails(result: Result<bool, BulletproofRwinError>) {
        assert!(
            !matches!(result, Ok(true)),
            "mutated statement unexpectedly verified"
        );
    }

    #[test]
    fn proof_curve_field_matches_secp_base_roundtrip() {
        let point = ProjectivePoint::GENERATOR * Scalar::from(17u64);
        let ark_point = ark_secp_point_from_k256(&point).unwrap();
        let (x, y) = ark_point.xy().unwrap();
        assert_eq!(*x, secp_base_from_bp_field(&bp_field_from_secp_base(x)));
        assert_eq!(*y, secp_base_from_bp_field(&bp_field_from_secp_base(y)));
    }

    #[test]
    fn secp_point_conversion_roundtrip() {
        let point = ProjectivePoint::GENERATOR * Scalar::from(99u64);
        let ark = ark_secp_point_from_k256(&point).unwrap();
        let recovered = k256_point_from_ark_secp(&ark).unwrap();
        assert_eq!(recovered, point);
    }

    #[test]
    fn packed_index_gadget_matches_native_value_above_64_bits() {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/PackedIndex"));
        let target_bytes = [0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        let target_bits = allocate_target_bits(&mut prover, &target_bytes, 65, true).unwrap();
        let packed = packed_index_gadget(&target_bits);
        let target_bit_values = target_bit_values_from_bytes(&target_bytes, 65).unwrap();
        assert_eq!(
            packed.value,
            Some(native_packed_index_field(&target_bit_values))
        );
    }

    #[test]
    fn groth_det_witness_hash_gadget_matches_native_above_64_bits() {
        let sid = tagged_hash(b"AG/test/bp-groth-det", b"hwin-65");
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let bits = vec![0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        let material = derive_groth_det_witness_material(&sid, &sk, &bits, 65).unwrap();
        let shared_point = material.shared_point.decode().unwrap();
        let target_bit_values = target_bit_values_from_bytes(&material.target_bits, 65).unwrap();
        let native =
            native_groth_det_witness_hash_value(&sid, 65, &target_bit_values, &shared_point)
                .unwrap();

        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/GrothDetHash"));
        let target_bits =
            allocate_target_bits(&mut prover, &material.target_bits, 65, true).unwrap();
        let shared_var =
            NonZeroAffineVar::allocate_witness(&mut prover, Some(&shared_point)).unwrap();
        let gadget = groth_det_witness_hash_gadget(
            &mut prover,
            &sid,
            65,
            &target_bits,
            &shared_var,
            &bulletproof_round_constants(),
        );
        assert_eq!(gadget.value, Some(native));
    }

    #[test]
    fn target_bit_allocation_uses_exact_ell_width() {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/TargetBits"));

        let before = prover.multipliers_len();
        let bits = allocate_target_bits(&mut prover, &[0x7f], 7, true).unwrap();

        assert_eq!(bits.len(), 7);
        assert!(prover.multipliers_len() - before < 32);
        assert!(target_bit_values_from_bytes(&[0xff], 7).is_err());
    }

    #[test]
    fn constant_bits_do_not_allocate_private_flags() {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/ConstantBits"));

        let bit = allocate_bit(&mut prover, Some(true)).unwrap();
        let after_bit = prover.multipliers_len();

        let false_or_bit = or_bits(&mut prover, &BitVar::constant(false), &bit).unwrap();
        let true_or_bit = or_bits(&mut prover, &BitVar::constant(true), &bit).unwrap();
        let selected = FieldVar::select(
            &mut prover,
            &BitVar::constant(false),
            &FieldVar::constant(BulletproofField::from(2u64)),
            &FieldVar::constant(BulletproofField::from(3u64)),
        );

        assert_eq!(false_or_bit.value(), Some(true));
        assert_eq!(true_or_bit.value(), Some(true));
        assert_eq!(selected.value, Some(BulletproofField::from(3u64)));
        assert_eq!(prover.multipliers_len(), after_bit);
    }

    #[test]
    fn known_on_curve_allocation_skips_redundant_curve_check() {
        let point = ProjectivePoint::GENERATOR * Scalar::from(17u64);
        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut checked = Prover::new(&pc_gens, Transcript::new(b"AG/BP/CheckedPoint"));
        let before_checked = checked.multipliers_len();
        let _ = NonZeroAffineVar::allocate_witness(&mut checked, Some(&point)).unwrap();
        let checked_muls = checked.multipliers_len() - before_checked;

        let mut known = Prover::new(&pc_gens, Transcript::new(b"AG/BP/KnownPoint"));
        let before_known = known.multipliers_len();
        let _ =
            NonZeroAffineVar::allocate_witness_known_on_curve(&mut known, Some(&point)).unwrap();
        let known_muls = known.multipliers_len() - before_known;

        assert!(checked_muls > known_muls);
    }

    #[test]
    fn groth_det_input_builder_supports_ell_128() {
        let sid = tagged_hash(b"AG/test/bp-groth-det", b"ell-128");
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let bits = vec![0x80; 16];
        let y = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &bits, 128).unwrap();
        let input = build_groth_det_input(
            &sid,
            &point_from_scalar(&sk),
            &point_from_scalar(&y),
            128,
            &sk,
            &bits,
        )
        .unwrap();
        assert_eq!(input.ell, 128);
        assert_eq!(input.material.target_bits, bits);
    }

    #[test]
    fn groth_det_prover_and_verifier_relation_sizes_match() {
        let sid = tagged_hash(b"AG/test/bp-groth-det", b"shape");
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let bits = fixed_width_bits(5, 8);
        let y = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &bits, 8).unwrap();
        let pk_d = point_from_scalar(&sk);
        let y_win_point = point_from_scalar(&y);
        let input = build_groth_det_input(&sid, &pk_d, &y_win_point, 8, &sk, &bits).unwrap();

        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/GrothDetShapeProver"));
        let mut prover_timing = GrothDetRelationTiming::default();
        build_groth_det_relation_profiled(&mut prover, &input, true, Some(&mut prover_timing))
            .unwrap();

        let verifier_input = groth_det_verifier_input(&sid, &pk_d, &y_win_point, 8);
        let mut verifier =
            Verifier::<BpAffine, _>::new(Transcript::new(b"AG/BP/GrothDetShapeVerifier"));
        let mut verifier_timing = GrothDetRelationTiming::default();
        build_groth_det_relation_profiled(
            &mut verifier,
            &verifier_input,
            false,
            Some(&mut verifier_timing),
        )
        .unwrap();

        assert_eq!(prover.multipliers_len(), verifier.multipliers_len());
        assert_eq!(
            prover_timing.bits_and_selectors_muls,
            verifier_timing.bits_and_selectors_muls
        );
        assert_eq!(
            prover_timing.tweak_scan_muls,
            verifier_timing.tweak_scan_muls
        );
        assert_eq!(
            prover_timing.valid_point_muls,
            verifier_timing.valid_point_muls
        );
        assert_eq!(prover_timing.pk_check_muls, verifier_timing.pk_check_muls);
        assert_eq!(
            prover_timing.shared_point_hash_muls,
            verifier_timing.shared_point_hash_muls
        );
        assert_eq!(
            prover_timing.ywin_public_muls,
            verifier_timing.ywin_public_muls
        );
    }

    #[test]
    fn fixed_base_mul_witness_matches_native_for_random_scalars() {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut rng = OsRng;
        for _ in 0..16 {
            let scalar = sample_scalar(&mut rng);
            let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/FixedBaseValue"));
            let bits = scalar_bits_le(&scalar)
                .into_iter()
                .map(|bit| allocate_bit(&mut prover, Some(bit)).unwrap())
                .collect::<Vec<_>>();
            let (affine, started) =
                fixed_base_mul_affine(&mut prover, &ProjectivePoint::GENERATOR, &bits).unwrap();
            let expected = ark_secp_point_from_k256(&point_from_scalar(&scalar)).unwrap();
            let (x, y) = expected.xy().unwrap();
            assert_eq!(started.value(), Some(true));
            assert_eq!(affine.x.value, Some(bp_field_from_secp_base(x)));
            assert_eq!(affine.y.value, Some(bp_field_from_secp_base(y)));
        }
    }

    #[test]
    fn fixed_base_window_sizes_match_native_for_random_scalars() {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut rng = OsRng;
        for window_bits in 2..=5 {
            for _ in 0..4 {
                let scalar = sample_scalar(&mut rng);
                let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/FixedWindow"));
                let bits = scalar_bits_le(&scalar)
                    .into_iter()
                    .map(|bit| allocate_bit(&mut prover, Some(bit)).unwrap())
                    .collect::<Vec<_>>();
                let (affine, started) = fixed_base_mul_affine_with_window(
                    &mut prover,
                    &ProjectivePoint::GENERATOR,
                    &bits,
                    window_bits,
                )
                .unwrap();
                let expected = ark_secp_point_from_k256(&point_from_scalar(&scalar)).unwrap();
                let (x, y) = expected.xy().unwrap();
                assert_eq!(started.value(), Some(true));
                assert_eq!(affine.x.value, Some(bp_field_from_secp_base(x)));
                assert_eq!(affine.y.value, Some(bp_field_from_secp_base(y)));
            }
        }
    }

    #[test]
    fn hidden_base_mul_witness_matches_native_for_random_scalars() {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut rng = OsRng;
        for _ in 0..16 {
            let scalar = sample_scalar(&mut rng);
            let base_scalar = sample_scalar(&mut rng);
            let base_point = point_from_scalar(&base_scalar);
            let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/VarBaseValue"));
            let bits = scalar_bits_le(&scalar)
                .into_iter()
                .map(|bit| allocate_bit(&mut prover, Some(bit)).unwrap())
                .collect::<Vec<_>>();
            let base = NonZeroAffineVar::allocate_witness(&mut prover, Some(&base_point)).unwrap();
            let (affine, started) = nonzero_base_mul_affine(&mut prover, &base, &bits).unwrap();
            let expected = ark_secp_point_from_k256(&(base_point * scalar)).unwrap();
            let (x, y) = expected.xy().unwrap();
            assert_eq!(started.value(), Some(true));
            assert_eq!(affine.x.value, Some(bp_field_from_secp_base(x)));
            assert_eq!(affine.y.value, Some(bp_field_from_secp_base(y)));
        }
    }

    #[test]
    fn hidden_base_window_sizes_match_native_for_random_scalars() {
        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut rng = OsRng;
        for window_bits in 2..=5 {
            for _ in 0..4 {
                let scalar = sample_scalar(&mut rng);
                let base_scalar = sample_scalar(&mut rng);
                let base_point = point_from_scalar(&base_scalar);
                let mut prover = Prover::new(&pc_gens, Transcript::new(b"AG/BP/VarWindow"));
                let bits = scalar_bits_le(&scalar)
                    .into_iter()
                    .map(|bit| allocate_bit(&mut prover, Some(bit)).unwrap())
                    .collect::<Vec<_>>();
                let base =
                    NonZeroAffineVar::allocate_witness(&mut prover, Some(&base_point)).unwrap();
                let (affine, started) =
                    nonzero_base_mul_windowed_affine(&mut prover, &base, &bits, window_bits)
                        .unwrap();
                let expected = ark_secp_point_from_k256(&(base_point * scalar)).unwrap();
                let (x, y) = expected.xy().unwrap();
                assert_eq!(started.value(), Some(true));
                assert_eq!(affine.x.value, Some(bp_field_from_secp_base(x)));
                assert_eq!(affine.y.value, Some(bp_field_from_secp_base(y)));
            }
        }
    }

    #[test]
    fn groth_det_native_hash_matches_witness_scalar_relation() {
        let sid = tagged_hash(b"AG/test/bp-groth-det", b"hash-relation");
        let mut rng = OsRng;
        for &ell in &[8u8, 65u8, 128u8] {
            let sk = sample_scalar(&mut rng);
            let bits = fixed_width_bits(7, ell);
            let y = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &bits, ell as u16).unwrap();
            let input = build_groth_det_input(
                &sid,
                &point_from_scalar(&sk),
                &point_from_scalar(&y),
                ell,
                &sk,
                &bits,
            )
            .unwrap();
            let target_bit_values =
                target_bit_values_from_bytes(&input.material.target_bits, ell).unwrap();
            let hash = native_groth_det_witness_hash_value(
                &sid,
                ell,
                &target_bit_values,
                &input.material.shared_point.decode().unwrap(),
            )
            .unwrap();
            let y_field = bp_field_from_bytes(&input.material.y_win_scalar);
            let n_term = if input.y_win_requires_reduction {
                bp_field_from_bytes(&SECP_SCALAR_ORDER_BYTES)
            } else {
                BulletproofField::ZERO
            };
            assert_eq!(hash, y_field + n_term);
        }
    }

    #[test]
    fn short_fixed_base_proof_rejects_wrong_public_result() {
        let bits = [true, true, false, true];
        let expected = ProjectivePoint::GENERATOR * Scalar::from(11u64);
        let wrong_expected = ProjectivePoint::GENERATOR * Scalar::from(12u64);
        let proof = prove_short_fixed_base_public_point(&bits, &expected).unwrap();

        verify_short_fixed_base_public_point(bits.len(), &expected, &proof).unwrap();
        assert!(verify_short_fixed_base_public_point(bits.len(), &wrong_expected, &proof).is_err());
    }

    #[test]
    fn short_hidden_base_proof_rejects_wrong_public_result() {
        let bits = [true, false, true, true];
        let scalar = Scalar::from(13u64);
        let base = ProjectivePoint::GENERATOR * Scalar::from(17u64);
        let expected = base * scalar;
        let wrong_expected = expected + ProjectivePoint::GENERATOR;
        let proof = prove_short_hidden_base_public_point(&bits, &base, &expected).unwrap();

        verify_short_hidden_base_public_point(bits.len(), &expected, &proof).unwrap();
        assert!(
            verify_short_hidden_base_public_point(bits.len(), &wrong_expected, &proof).is_err()
        );
    }

    #[test]
    fn groth_det_input_builder_rejects_inconsistent_public_points() {
        let sid = tagged_hash(b"AG/test/bp-groth-det", b"inconsistent-public");
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let bits = fixed_width_bits(5, 8);
        let y = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &bits, 8).unwrap();
        let pk = point_from_scalar(&sk);
        let y_win_point = point_from_scalar(&y);

        assert!(
            build_groth_det_input(
                &sid,
                &(pk + ProjectivePoint::GENERATOR),
                &y_win_point,
                8,
                &sk,
                &bits,
            )
            .is_err()
        );
        assert!(
            build_groth_det_input(
                &sid,
                &pk,
                &(y_win_point + ProjectivePoint::GENERATOR),
                8,
                &sk,
                &bits,
            )
            .is_err()
        );
    }

    #[test]
    #[ignore = "expensive Bulletproof proof generation"]
    fn bulletproof_groth_det_direct_roundtrip_small_ell() {
        let sid = tagged_hash(b"AG/test/bp-groth-det-direct", b"roundtrip");
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let bits = fixed_width_bits(5, 8);
        let y = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &bits, 8).unwrap();
        let pk_d = point_from_scalar(&sk);
        let y_win_point = point_from_scalar(&y);
        let input = build_groth_det_input(&sid, &pk_d, &y_win_point, 8, &sk, &bits).unwrap();

        let pc_gens = PedersenGens::<BpAffine>::default();
        let mut prover = Prover::new(
            &pc_gens,
            groth_det_statement_transcript(&input.sid, input.ell, &input.pk_d, &input.y_win_point),
        );
        build_groth_det_relation(&mut prover, &input, true).unwrap();
        let bp_gens =
            bulletproof_gens_for_capacity(prover.multipliers_len().max(1).next_power_of_two());
        let proof = prover.prove(&mut rng, bp_gens.as_ref()).unwrap();

        let verify_input = groth_det_verifier_input(&sid, &pk_d, &y_win_point, 8);
        let mut verifier = Verifier::<BpAffine, _>::new(groth_det_statement_transcript(
            &verify_input.sid,
            verify_input.ell,
            &verify_input.pk_d,
            &verify_input.y_win_point,
        ));
        build_groth_det_relation(&mut verifier, &verify_input, false).unwrap();
        verifier.verify(&proof, &pc_gens, bp_gens.as_ref()).unwrap();
    }

    #[test]
    #[ignore = "expensive Bulletproof proof generation"]
    fn dual_curve_hidden_base_mul_groth_det_sample_verifies() {
        let scalar = ag_crypto::hash_scalar_nonzero(b"AG/BP/GrothDetVarBase", b"scalar");
        let bits = fixed_width_bits(5, 8);
        let base = ag_rwin_core::groth_det_hg(&bits, 8).unwrap();
        let proof = prove_hidden_base_mul_public_point(&scalar, &base).unwrap();
        let expected = base * scalar;
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 16, 1);
        let mut verifier = Verifier::<BpAffine, _>::new(Transcript::new(b"AG/BP/VarBase"));
        let bits = allocate_scalar_bits(&mut verifier, &scalar, false);
        let base_witness = NonZeroAffineVar::allocate_witness(&mut verifier, None).unwrap();
        let (result_affine, started) =
            nonzero_base_mul_affine(&mut verifier, &base_witness, &bits).unwrap();
        constrain_bit_true(&mut verifier, &started);
        constrain_affine_matches_point(&mut verifier, &result_affine, &expected);
        verifier.verify(&proof, &pc_gens, &bp_gens).unwrap();
    }

    #[test]
    fn dual_curve_on_curve_smoke_proof_verifies() {
        let point = ProjectivePoint::GENERATOR * Scalar::from(23u64);
        let (proof, commitments) = prove_on_curve_public_point(&point).unwrap();
        verify_on_curve_public_point(&proof, &commitments).unwrap();
    }

    #[test]
    #[ignore = "expensive Bulletproof proof generation"]
    fn dual_curve_fixed_base_mul_smoke_proof_verifies() {
        let scalar = Scalar::from(37u64);
        let proof = prove_fixed_base_public_key(&scalar).unwrap();
        verify_fixed_base_public_key(&scalar, &proof).unwrap();
    }

    #[test]
    #[ignore = "expensive Bulletproof proof generation"]
    fn dual_curve_fixed_base_mul_large_scalar_smoke_proof_verifies() {
        let scalar = ag_crypto::hash_scalar_nonzero(b"AG/BP/FixedBaseLarge", b"scalar");
        let proof = prove_fixed_base_public_key(&scalar).unwrap();
        verify_fixed_base_public_key(&scalar, &proof).unwrap();
    }

    #[test]
    #[ignore = "expensive Bulletproof proof generation"]
    fn dual_curve_hidden_base_mul_smoke_proof_verifies() {
        let scalar = Scalar::from(11u64);
        let base = ProjectivePoint::GENERATOR * Scalar::from(13u64);
        let proof = prove_hidden_base_mul_public_point(&scalar, &base).unwrap();
        let expected = base * scalar;
        let pc_gens = PedersenGens::<BpAffine>::default();
        let bp_gens = BulletproofGens::<BpAffine>::new(1 << 16, 1);
        let mut verifier = Verifier::<BpAffine, _>::new(Transcript::new(b"AG/BP/VarBase"));
        let bits = allocate_scalar_bits(&mut verifier, &scalar, false);
        let base_witness = NonZeroAffineVar::allocate_witness(&mut verifier, None).unwrap();
        let (result_affine, started) =
            nonzero_base_mul_affine(&mut verifier, &base_witness, &bits).unwrap();
        constrain_bit_true(&mut verifier, &started);
        constrain_affine_matches_point(&mut verifier, &result_affine, &expected);
        verifier.verify(&proof, &pc_gens, &bp_gens).unwrap();
    }

    #[test]
    #[ignore = "expensive Bulletproof proof generation"]
    fn bulletproof_groth_det_roundtrip_small_ell() {
        let sid = tagged_hash(b"AG/test/bp-groth-det", b"roundtrip");
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let bits = fixed_width_bits(5, 8);
        let y = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &bits, 8).unwrap();
        let proof = prove_bulletproof_groth_det(
            &sid,
            &point_from_scalar(&sk),
            &point_from_scalar(&y),
            8,
            &sk,
            &bits,
            &mut rng,
        )
        .unwrap();
        assert!(
            verify_bulletproof_groth_det(
                &sid,
                &point_from_scalar(&sk),
                &point_from_scalar(&y),
                8,
                &proof,
            )
            .unwrap()
        );
    }

    #[test]
    #[ignore = "expensive Bulletproof proof generation"]
    fn bulletproof_groth_det_rejects_mutated_public_statement() {
        let sid = tagged_hash(b"AG/test/bp-groth-det", b"negative-statement");
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let bits = fixed_width_bits(5, 8);
        let y = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &bits, 8).unwrap();
        let pk = point_from_scalar(&sk);
        let y_win_point = point_from_scalar(&y);
        let proof =
            prove_bulletproof_groth_det(&sid, &pk, &y_win_point, 8, &sk, &bits, &mut rng).unwrap();

        assert!(verify_bulletproof_groth_det(&sid, &pk, &y_win_point, 8, &proof).unwrap());

        let mut wrong_sid = sid;
        wrong_sid[0] ^= 1;
        assert_verification_fails(verify_bulletproof_groth_det(
            &wrong_sid,
            &pk,
            &y_win_point,
            8,
            &proof,
        ));
        assert_verification_fails(verify_bulletproof_groth_det(
            &sid,
            &(pk + ProjectivePoint::GENERATOR),
            &y_win_point,
            8,
            &proof,
        ));
        assert_verification_fails(verify_bulletproof_groth_det(
            &sid,
            &pk,
            &(y_win_point + ProjectivePoint::GENERATOR),
            8,
            &proof,
        ));
        assert_verification_fails(verify_bulletproof_groth_det(
            &sid,
            &pk,
            &y_win_point,
            9,
            &proof,
        ));
    }

    #[test]
    fn secp_scalar_roundtrip_matches_k256() {
        let scalar = Scalar::from(123456u64);
        let ark = secp_scalar_from_k256(&scalar);
        let recovered = k256_scalar_from_secp_scalar(&ark).unwrap();
        assert_eq!(recovered, scalar);
    }
}
