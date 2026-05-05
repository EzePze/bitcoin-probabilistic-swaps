use ag_crypto::{
    GROTH_DET_TWEAK_BOUND, HgScheme, OprfClientState, PointBytes, SessionId, guess_be32_from_bits,
    hg_groth_det_trace_v1, oprf_finalize_point, oprf_output_point_from_hg, oprf_req_from_point,
    point_from_scalar, scalar_to_bytes,
};
use ark_ff::{AdditiveGroup, Field, PrimeField};
use ark_secp256k1::Fq as SecpBaseField;
use k256::{ProjectivePoint, Scalar};
use rand_core::CryptoRngCore;
use serde::{Deserialize, Serialize};

use crate::{
    BULLETPROOF_POINT_MIMC_DOMAIN, RwinCoreError, bulletproof_point_hash_to_scalar,
    hash::{bulletproof_point_hash_fields_with_iv, point_xy_bytes},
};

pub const GROTH_DET_MAX_ELL: u16 = 128;
pub const GROTH_DET_HG_VERSION: u16 = 1;
pub const GROTH_DET_MAIN_RELATION_VERSION: u16 = 1;
pub const GROTH_DET_HWIN_VERSION: u16 = 4;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrothDetRwinWitnessMaterial {
    pub ell: u16,
    pub hg_scheme: HgScheme,
    pub target_bits: Vec<u8>,
    pub guess_be_32: [u8; 32],
    pub mapped_point: PointBytes,
    pub selected_tweak: u8,
    pub invalid_roots: Vec<[u8; 32]>,
    pub valid_z: [u8; 32],
    pub shared_point: PointBytes,
    pub y_win_scalar: [u8; 32],
    pub y_win_point: PointBytes,
}

pub fn validate_groth_det_ell(ell: u16) -> Result<(), RwinCoreError> {
    if (1..=GROTH_DET_MAX_ELL).contains(&ell) {
        Ok(())
    } else {
        Err(RwinCoreError::InvalidEll)
    }
}

fn session_id_halves(sid: &SessionId) -> ([u8; 16], [u8; 16]) {
    let mut sid_lo = [0u8; 16];
    let mut sid_hi = [0u8; 16];
    sid_lo.copy_from_slice(&sid[..16]);
    sid_hi.copy_from_slice(&sid[16..]);
    (sid_lo, sid_hi)
}

fn packed_guess_and_ell(bits: &[u8], ell: u16) -> Result<SecpBaseField, RwinCoreError> {
    let guess = guess_be32_from_bits(ell, bits)?;
    let bit_values = (0..ell as usize)
        .map(|index| {
            let absolute = (32 * 8 - ell as usize) + index;
            let byte = absolute / 8;
            let bit_in_byte = 7 - (absolute % 8);
            Ok((guess[byte] >> bit_in_byte) & 1)
        })
        .collect::<Result<Vec<_>, RwinCoreError>>()?;
    let packed_guess = bit_values.iter().fold(SecpBaseField::ZERO, |acc, bit| {
        acc.double()
            + if *bit == 1 {
                SecpBaseField::ONE
            } else {
                SecpBaseField::ZERO
            }
    });
    let two_pow_128 = SecpBaseField::from(2u64).pow([128]);
    Ok(packed_guess + SecpBaseField::from(ell as u64) * two_pow_128)
}

fn practical_message_fields_for_groth_det(
    sid: &SessionId,
    ell: u16,
    bits: &[u8],
    shared_point: &ProjectivePoint,
) -> Result<Vec<ark_secp256k1::Fq>, RwinCoreError> {
    let width = (ell as usize).div_ceil(8);
    if bits.len() != width {
        return Err(RwinCoreError::InvalidTargetLength);
    }
    let packed_guess_and_ell_field = packed_guess_and_ell(bits, ell)?;
    let (sid_lo, sid_hi) = session_id_halves(sid);
    let sid_lo_field = SecpBaseField::from_be_bytes_mod_order(&sid_lo);
    let sid_hi_field = SecpBaseField::from_be_bytes_mod_order(&sid_hi);
    let (x_bytes, y_bytes) = point_xy_bytes(shared_point)?;
    let x = SecpBaseField::from_be_bytes_mod_order(&x_bytes);
    let y = SecpBaseField::from_be_bytes_mod_order(&y_bytes);
    Ok(vec![
        sid_lo_field,
        sid_hi_field,
        packed_guess_and_ell_field,
        x,
        y,
    ])
}

pub fn groth_det_hg(bits: &[u8], ell: u16) -> Result<ProjectivePoint, RwinCoreError> {
    validate_groth_det_ell(ell)?;
    let guess_be_32 = guess_be32_from_bits(ell, bits)?;
    Ok(hg_groth_det_trace_v1(ell, &guess_be_32)?.point)
}

pub fn groth_det_req(
    bits: &[u8],
    ell: u16,
    rng: &mut impl CryptoRngCore,
) -> Result<(OprfClientState, ProjectivePoint), RwinCoreError> {
    let hg_point = groth_det_hg(bits, ell)?;
    Ok(oprf_req_from_point(bits, &hg_point, rng))
}

pub fn groth_det_output_point(
    secret: &Scalar,
    input_bits: &[u8],
    ell: u16,
) -> Result<ProjectivePoint, RwinCoreError> {
    let hg_point = groth_det_hg(input_bits, ell)?;
    Ok(oprf_output_point_from_hg(secret, &hg_point))
}

pub fn groth_det_oprf_eval(
    sid: &SessionId,
    secret: &Scalar,
    input_bits: &[u8],
    ell: u16,
) -> Result<Scalar, RwinCoreError> {
    let shared_point = groth_det_output_point(secret, input_bits, ell)?;
    let message = practical_message_fields_for_groth_det(sid, ell, input_bits, &shared_point)?;
    let hash = bulletproof_point_hash_fields_with_iv(BULLETPROOF_POINT_MIMC_DOMAIN, &message);
    bulletproof_point_hash_to_scalar(&hash)
}

pub fn groth_det_oprf_finalize(
    sid: &SessionId,
    state: &OprfClientState,
    response: &ProjectivePoint,
    ell: u16,
) -> Result<Scalar, RwinCoreError> {
    validate_groth_det_ell(ell)?;
    let shared_point = oprf_finalize_point(state, response)?;
    let message =
        practical_message_fields_for_groth_det(sid, ell, &state.input_bits, &shared_point)?;
    let hash = bulletproof_point_hash_fields_with_iv(BULLETPROOF_POINT_MIMC_DOMAIN, &message);
    bulletproof_point_hash_to_scalar(&hash)
}

pub fn derive_groth_det_witness_material(
    sid: &SessionId,
    sk_d: &Scalar,
    bits: &[u8],
    ell: u16,
) -> Result<GrothDetRwinWitnessMaterial, RwinCoreError> {
    validate_groth_det_ell(ell)?;
    let guess_be_32 = guess_be32_from_bits(ell, bits)?;
    let trace = hg_groth_det_trace_v1(ell, &guess_be_32)?;
    if trace.invalid_roots.len() != GROTH_DET_TWEAK_BOUND as usize {
        return Err(RwinCoreError::InvalidTargetLength);
    }
    let shared_point = oprf_output_point_from_hg(sk_d, &trace.point);
    let message = practical_message_fields_for_groth_det(sid, ell, bits, &shared_point)?;
    let y_win = bulletproof_point_hash_to_scalar(&bulletproof_point_hash_fields_with_iv(
        BULLETPROOF_POINT_MIMC_DOMAIN,
        &message,
    ))?;
    Ok(GrothDetRwinWitnessMaterial {
        ell,
        hg_scheme: HgScheme::GrothDetSecp256k1T128V1,
        target_bits: bits.to_vec(),
        guess_be_32,
        mapped_point: PointBytes::compressed(&trace.point),
        selected_tweak: trace.selected_tweak,
        invalid_roots: trace.invalid_roots,
        valid_z: trace.valid_z,
        shared_point: PointBytes::compressed(&shared_point),
        y_win_scalar: scalar_to_bytes(&y_win),
        y_win_point: PointBytes::compressed(&point_from_scalar(&y_win)),
    })
}
