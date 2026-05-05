use ag_rwin_bulletproof::{prove_bulletproof_groth_det, verify_bulletproof_groth_det};

use crate::{
    ProofError, ProtocolVariant, RWinProof, RWinProveInput, SetupProofEnvelope, groth_det_profile,
};

pub fn prove_rwin(
    input: RWinProveInput<'_>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<RWinProof, ProofError> {
    match input.protocol_variant {
        ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched => {
            Err(ProofError::InvalidParameter)
        }
        ProtocolVariant::GrothDetBpV1 => Ok(RWinProof::BulletproofGrothDet(
            prove_bulletproof_groth_det(
                input.sid,
                input.pk_d,
                input.y_win_point,
                input.ell,
                input.sk_d,
                input.y_tgt_bits,
                rng,
            )
            .map_err(|err| ProofError::Bulletproof(err.to_string()))?,
        )),
    }
}

pub fn verify_rwin(
    sid: &ag_crypto::SessionId,
    pk_d: &k256::ProjectivePoint,
    y_win_point: &k256::ProjectivePoint,
    ell: u8,
    proof: &RWinProof,
) -> Result<bool, ProofError> {
    match proof {
        RWinProof::CutAndChoose(_) | RWinProof::CutAndChooseBatched(_) => {
            Err(ProofError::InvalidParameter)
        }
        RWinProof::BulletproofGrothDet(inner) => {
            verify_bulletproof_groth_det(sid, pk_d, y_win_point, ell, inner)
                .map_err(|err| ProofError::Bulletproof(err.to_string()))
        }
    }
}

pub fn prove_setup_envelope(
    input: RWinProveInput<'_>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<SetupProofEnvelope, ProofError> {
    let profile = match input.protocol_variant {
        ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched => {
            return Err(ProofError::InvalidParameter);
        }
        ProtocolVariant::GrothDetBpV1 => groth_det_profile(),
    };
    let pi_main = prove_rwin(input, rng)?;
    Ok(SetupProofEnvelope {
        protocol_variant: profile.protocol_variant,
        hg_scheme: profile.hg_scheme,
        hg_version: profile.hg_version,
        hwin_version: profile.hwin_version,
        main_relation_version: profile.main_relation_version,
        pi_main,
    })
}

pub fn verify_setup_envelope(
    sid: &ag_crypto::SessionId,
    pk_d: &k256::ProjectivePoint,
    y_win_point: &k256::ProjectivePoint,
    ell: u8,
    envelope: &SetupProofEnvelope,
) -> Result<bool, ProofError> {
    let expected = match envelope.protocol_variant {
        ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched => {
            return Err(ProofError::InvalidParameter);
        }
        ProtocolVariant::GrothDetBpV1 => groth_det_profile(),
    };
    if envelope.hg_scheme != expected.hg_scheme
        || envelope.hg_version != expected.hg_version
        || envelope.hwin_version != expected.hwin_version
        || envelope.main_relation_version != expected.main_relation_version
    {
        return Err(ProofError::InvalidParameter);
    }
    match envelope.protocol_variant {
        ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched => {
            Err(ProofError::InvalidParameter)
        }
        ProtocolVariant::GrothDetBpV1 => {
            let RWinProof::BulletproofGrothDet(inner) = &envelope.pi_main else {
                return Err(ProofError::InvalidParameter);
            };
            verify_bulletproof_groth_det(sid, pk_d, y_win_point, ell, inner)
                .map_err(|err| ProofError::Bulletproof(err.to_string()))
        }
    }
}
