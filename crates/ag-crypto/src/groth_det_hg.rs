use k256::{
    FieldElement, ProjectivePoint,
    elliptic_curve::{group::prime::PrimeCurveAffine, sec1::FromEncodedPoint},
};
use serde::{Deserialize, Serialize};

use crate::CryptoError;

pub const GROTH_DET_TWEAK_BOUND: u16 = 128;
pub const MAX_GROTH_DET_ELL: u16 = 128;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum HgScheme {
    GrothDetSecp256k1T128V1,
}

impl HgScheme {
    pub const fn label(self) -> &'static str {
        match self {
            Self::GrothDetSecp256k1T128V1 => "groth_det_secp256k1_t128_v1",
        }
    }
}

#[derive(Clone, Debug)]
pub struct GrothDetTraceV1 {
    pub selected_tweak: u8,
    pub point: ProjectivePoint,
    pub valid_z: [u8; 32],
    pub invalid_roots: Vec<[u8; 32]>,
}

fn expected_guess_width(ell: u16) -> Result<usize, CryptoError> {
    if !(1..=MAX_GROTH_DET_ELL).contains(&ell) {
        return Err(CryptoError::InvalidEll);
    }
    Ok((ell as usize).div_ceil(8))
}

pub fn mask_guess_be32(ell: u16, guess_be_32: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let width = expected_guess_width(ell)?;
    let mut out = *guess_be_32;
    let prefix = out.len().saturating_sub(width);
    for byte in out[..prefix].iter_mut() {
        *byte = 0;
    }
    if !ell.is_multiple_of(8) {
        let used = (ell % 8) as u8;
        let mask = (1u8 << used) - 1;
        out[prefix] &= mask;
    }
    Ok(out)
}

pub fn guess_be32_from_bits(ell: u16, guess_bits: &[u8]) -> Result<[u8; 32], CryptoError> {
    let width = expected_guess_width(ell)?;
    if guess_bits.len() != width {
        return Err(CryptoError::InvalidInputLength);
    }
    let mut guess_be_32 = [0u8; 32];
    let start = guess_be_32.len() - width;
    guess_be_32[start..].copy_from_slice(guess_bits);
    mask_guess_be32(ell, &guess_be_32)
}

fn point_from_xy(x: &FieldElement, y: &FieldElement) -> Result<ProjectivePoint, CryptoError> {
    let x_bytes: [u8; 32] = x.to_bytes().into();
    let y_bytes: [u8; 32] = y.to_bytes().into();
    let encoded =
        k256::EncodedPoint::from_affine_coordinates(&x_bytes.into(), &y_bytes.into(), false);
    let affine = k256::AffinePoint::from_encoded_point(&encoded);
    let affine = Option::<k256::AffinePoint>::from(affine).ok_or(CryptoError::InvalidPoint)?;
    if bool::from(affine.is_identity()) {
        return Err(CryptoError::PointAtInfinity);
    }
    Ok(ProjectivePoint::from(affine))
}

pub fn hg_groth_det_trace_v1(
    ell: u16,
    guess_be_32: &[u8; 32],
) -> Result<GrothDetTraceV1, CryptoError> {
    let guess_be_32 = mask_guess_be32(ell, guess_be_32)?;
    let m = FieldElement::from_bytes(&guess_be_32.into())
        .into_option()
        .ok_or(CryptoError::InvalidPoint)?;
    let t = FieldElement::from(GROTH_DET_TWEAK_BOUND as u64);
    let base_x = m * t;
    let mut invalid_roots = vec![[0u8; 32]; GROTH_DET_TWEAK_BOUND as usize];
    for tweak in 0..GROTH_DET_TWEAK_BOUND {
        let x = base_x + FieldElement::from(tweak as u64);
        let rhs = x.square() * x + FieldElement::from(7u64);
        if let Some(mut y) = Option::<FieldElement>::from(rhs.sqrt()) {
            if Option::<FieldElement>::from(y.sqrt()).is_none() {
                y = -y;
            }
            let z = Option::<FieldElement>::from(y.sqrt()).ok_or(CryptoError::StatementMismatch)?;
            let point = point_from_xy(&x, &y)?;
            return Ok(GrothDetTraceV1 {
                selected_tweak: tweak as u8,
                point,
                valid_z: z.to_bytes().into(),
                invalid_roots,
            });
        }
        let neg_rhs = -rhs.normalize();
        let invalid =
            Option::<FieldElement>::from(neg_rhs.sqrt()).ok_or(CryptoError::StatementMismatch)?;
        invalid_roots[tweak as usize] = invalid.to_bytes().into();
    }
    Err(CryptoError::StatementMismatch)
}

pub fn hg_groth_det_v1(ell: u16, guess_be_32: &[u8; 32]) -> Result<ProjectivePoint, CryptoError> {
    Ok(hg_groth_det_trace_v1(ell, guess_be_32)?.point)
}

pub fn hg_with_scheme(
    scheme: HgScheme,
    ell: u16,
    guess_be_32: &[u8; 32],
) -> Result<ProjectivePoint, CryptoError> {
    match scheme {
        HgScheme::GrothDetSecp256k1T128V1 => hg_groth_det_v1(ell, guess_be_32),
    }
}

pub fn hg_with_scheme_from_bits(
    scheme: HgScheme,
    ell: u16,
    guess_bits: &[u8],
) -> Result<ProjectivePoint, CryptoError> {
    let guess_be_32 = guess_be32_from_bits(ell, guess_bits)?;
    hg_with_scheme(scheme, ell, &guess_be_32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groth_det_hg_is_deterministic() {
        let guess = guess_be32_from_bits(64, &[0x12, 0x34, 0x56, 0x78, 0, 0, 0, 1]).unwrap();
        let first = hg_groth_det_v1(64, &guess).unwrap();
        let second = hg_groth_det_v1(64, &guess).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn groth_det_masks_unused_top_bits() {
        let masked = guess_be32_from_bits(13, &[0xff, 0xff]).unwrap();
        assert_eq!(masked[30] & 0b1110_0000, 0);
    }

    #[test]
    fn groth_det_rejects_above_128_bits() {
        assert!(matches!(
            guess_be32_from_bits(129, &[0u8; 17]),
            Err(CryptoError::InvalidEll)
        ));
    }
}
