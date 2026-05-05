use ag_crypto::{CryptoError, tagged_hash};
use ark_ff::{BigInteger, Field, PrimeField};
use ark_secp256k1::Fq as SecpBaseField;
use k256::{
    FieldBytes, ProjectivePoint, Scalar,
    elliptic_curve::{bigint::U256, ops::Reduce, sec1::ToEncodedPoint},
};
use once_cell::sync::Lazy;

use crate::RwinCoreError;

pub const BULLETPROOF_MIMC_ROUNDS: usize = 110;
pub const BULLETPROOF_POINT_MIMC_DOMAIN: u64 = 0x4147_4250_574e;

static BULLETPROOF_POINT_ROUND_CONSTANTS: Lazy<[SecpBaseField; BULLETPROOF_MIMC_ROUNDS]> =
    Lazy::new(|| {
        std::array::from_fn(|index| {
            SecpBaseField::from_be_bytes_mod_order(&tagged_hash(
                b"AG/BP/PointMiMC/round",
                &(index as u32).to_be_bytes(),
            ))
        })
    });

pub fn point_xy_bytes(point: &ProjectivePoint) -> Result<([u8; 32], [u8; 32]), RwinCoreError> {
    let encoded = point.to_encoded_point(false);
    let bytes = encoded.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(CryptoError::InvalidPoint.into());
    }
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(&bytes[1..33]);
    y.copy_from_slice(&bytes[33..65]);
    Ok((x, y))
}

fn bulletproof_point_field_to_bytes(value: &SecpBaseField) -> [u8; 32] {
    let bigint = value.into_bigint();
    let encoded = bigint.to_bytes_be();
    let mut bytes = [0u8; 32];
    let start = bytes.len() - encoded.len();
    bytes[start..].copy_from_slice(&encoded);
    bytes
}

pub fn bulletproof_point_hash_fields_with_iv(iv: u64, message: &[SecpBaseField]) -> SecpBaseField {
    let mut state = SecpBaseField::from(iv);
    for element in message {
        state += element;
        state = bulletproof_point_mimc_permute(state);
    }
    bulletproof_point_mimc_permute(state)
}

pub fn bulletproof_point_round_constants() -> &'static [SecpBaseField; BULLETPROOF_MIMC_ROUNDS] {
    &BULLETPROOF_POINT_ROUND_CONSTANTS
}

pub fn bulletproof_point_mimc_permute(mut state: SecpBaseField) -> SecpBaseField {
    for constant in bulletproof_point_round_constants().iter() {
        let t = state + constant;
        let t2 = t.square();
        let t4 = t2.square();
        state = t4 * t;
    }
    state
}

pub fn bulletproof_point_hash_fields(message: &[SecpBaseField]) -> SecpBaseField {
    bulletproof_point_hash_fields_with_iv(BULLETPROOF_POINT_MIMC_DOMAIN, message)
}

pub fn bulletproof_point_hash_to_scalar(
    hash_value: &SecpBaseField,
) -> Result<Scalar, RwinCoreError> {
    Ok(<Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(
        bulletproof_point_field_to_bytes(hash_value),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn point_hash_to_scalar_is_stable() {
        let message = vec![SecpBaseField::from(7u64), SecpBaseField::from(11u64)];
        let hash = bulletproof_point_hash_fields(&message);
        let first = bulletproof_point_hash_to_scalar(&hash).unwrap();
        let second = bulletproof_point_hash_to_scalar(&hash).unwrap();
        assert_eq!(first, second);
    }
}
