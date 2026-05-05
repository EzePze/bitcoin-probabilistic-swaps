use ag_crypto::{CryptoError, HgScheme, PointBytes, ScalarBytes, SessionId};
use ag_rwin_bulletproof::BulletproofGrothDetProof;
use ag_rwin_core::{
    GROTH_DET_HG_VERSION, GROTH_DET_HWIN_VERSION, GROTH_DET_MAIN_RELATION_VERSION, RwinCoreError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LightningDlogSha256LinkProof {
    pub sid: SessionId,
    pub role: Vec<u8>,
    pub proof: ag_ln_link_groth16::HtlcDlogLinkProof,
}

#[derive(Debug, Error)]
pub enum ProofError {
    #[error("crypto failure: {0}")]
    Crypto(#[from] CryptoError),
    #[error("relation failure: {0}")]
    RwinCore(#[from] RwinCoreError),
    #[error("bulletproof backend failure: {0}")]
    Bulletproof(String),
    #[error("lightning link proof failure: {0}")]
    LightningLink(String),
    #[error("proof verification failed")]
    VerificationFailed,
    #[error("invalid parameter")]
    InvalidParameter,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProtocolVariant {
    CutAndChoose,
    CutAndChooseBatched,
    GrothDetBpV1,
}

pub const CUT_AND_CHOOSE_RWIN_RELATION_VERSION: u16 = 4;
pub const CUT_AND_CHOOSE_BATCHED_RWIN_RELATION_VERSION: u16 = 5;
pub const CUT_AND_CHOOSE_HWIN_VERSION: u16 = 2;
pub const CUT_AND_CHOOSE_MAX_ELL: u8 = 16;
pub const DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN: u16 = 80;
pub const MAX_CUT_AND_CHOOSE_LAMBDA_WIN: u16 = 512;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtocolProfile {
    pub protocol_variant: ProtocolVariant,
    pub hg_scheme: HgScheme,
    pub hg_version: u16,
    pub hwin_version: u16,
    pub main_relation_version: u16,
}

pub fn cut_and_choose_profile() -> ProtocolProfile {
    ProtocolProfile {
        protocol_variant: ProtocolVariant::CutAndChoose,
        hg_scheme: HgScheme::GrothDetSecp256k1T128V1,
        hg_version: GROTH_DET_HG_VERSION,
        hwin_version: CUT_AND_CHOOSE_HWIN_VERSION,
        main_relation_version: CUT_AND_CHOOSE_RWIN_RELATION_VERSION,
    }
}

pub fn cut_and_choose_batched_profile() -> ProtocolProfile {
    ProtocolProfile {
        protocol_variant: ProtocolVariant::CutAndChooseBatched,
        hg_scheme: HgScheme::GrothDetSecp256k1T128V1,
        hg_version: GROTH_DET_HG_VERSION,
        hwin_version: CUT_AND_CHOOSE_HWIN_VERSION,
        main_relation_version: CUT_AND_CHOOSE_BATCHED_RWIN_RELATION_VERSION,
    }
}

pub fn groth_det_profile() -> ProtocolProfile {
    ProtocolProfile {
        protocol_variant: ProtocolVariant::GrothDetBpV1,
        hg_scheme: HgScheme::GrothDetSecp256k1T128V1,
        hg_version: GROTH_DET_HG_VERSION,
        hwin_version: GROTH_DET_HWIN_VERSION,
        main_relation_version: GROTH_DET_MAIN_RELATION_VERSION,
    }
}

#[derive(Clone, Copy)]
pub struct CiphertextOrStatement<'a> {
    pub sid: &'a SessionId,
    pub pk: &'a k256::ProjectivePoint,
    pub u_base: &'a k256::ProjectivePoint,
    pub u_rho: &'a k256::ProjectivePoint,
    pub v: &'a k256::ProjectivePoint,
    pub ell: u8,
}

#[derive(Clone, Copy)]
pub struct CiphertextOrWitness<'a> {
    pub sk: &'a k256::Scalar,
    pub rho: &'a k256::Scalar,
    pub y_bits: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct OpeningHiddenBaseProveStatement<'a> {
    pub sid: &'a SessionId,
    pub u_base: &'a k256::ProjectivePoint,
    pub u_rho: &'a k256::ProjectivePoint,
    pub x: &'a k256::ProjectivePoint,
    pub a: &'a k256::ProjectivePoint,
    pub y: &'a k256::ProjectivePoint,
}

#[derive(Clone, Copy)]
pub struct OpeningHiddenBaseStatement<'a> {
    pub sid: &'a SessionId,
    pub u_base: &'a k256::ProjectivePoint,
    pub u_rho: &'a k256::ProjectivePoint,
    pub x: &'a k256::ProjectivePoint,
    pub a: &'a k256::ProjectivePoint,
    pub y: &'a k256::ProjectivePoint,
    pub u_alpha: &'a k256::ProjectivePoint,
    pub t_u: &'a k256::ProjectivePoint,
    pub t_g: &'a k256::ProjectivePoint,
}

#[derive(Clone, Copy)]
pub struct OpeningHiddenBaseWitness<'a> {
    pub alpha: &'a k256::Scalar,
    pub rho: &'a k256::Scalar,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningHiddenBaseOutput {
    pub u_alpha: k256::ProjectivePoint,
    pub t_u: k256::ProjectivePoint,
    pub t_g: k256::ProjectivePoint,
    pub proof: OpeningHiddenBaseProof,
}

#[derive(Clone, Copy)]
pub struct CutAndChooseProveInput<'a> {
    pub sid: &'a SessionId,
    pub pk_d: &'a k256::ProjectivePoint,
    pub y_win_point: &'a k256::ProjectivePoint,
    pub ell: u8,
    pub lambda_win: u16,
    pub sk_d: &'a k256::Scalar,
    pub y_tgt_bits: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct RWinProveInput<'a> {
    pub protocol_variant: ProtocolVariant,
    pub sid: &'a SessionId,
    pub pk_d: &'a k256::ProjectivePoint,
    pub y_win_point: &'a k256::ProjectivePoint,
    pub ell: u8,
    pub lambda_win: u16,
    pub sk_d: &'a k256::Scalar,
    pub y_tgt_bits: &'a [u8],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DLogProof {
    pub commitment: PointBytes,
    pub response: ScalarBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PointREncProof {
    pub r1: PointBytes,
    pub r2: PointBytes,
    pub r3: PointBytes,
    pub z_sk: ScalarBytes,
    pub z_alpha: ScalarBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum REncProof {
    PointElGamal(PointREncProof),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiphertextOrBranchProof {
    pub m_point: PointBytes,
    pub challenge: ScalarBytes,
    pub z_sk: ScalarBytes,
    pub z_rho: ScalarBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CiphertextOrProof {
    pub ell: u8,
    pub branches: Vec<CiphertextOrBranchProof>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RWinCiphertextWitness {
    pub u: PointBytes,
    pub v: PointBytes,
    pub proof: CiphertextOrProof,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RWinCommitment {
    pub u: ScalarBytes,
    pub r_commit: PointBytes,
    pub a_point: PointBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CutAndChooseChallenge {
    pub selected: Vec<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CutAndChooseRWinCommitmentRound {
    pub ell: u8,
    pub lambda_win: u16,
    pub ciphertext: RWinCiphertextWitness,
    pub commitments: Vec<RWinCommitment>,
}

#[derive(Clone, Debug)]
pub struct CutAndChooseRWinProverState {
    pub(crate) sid: SessionId,
    pub(crate) ell: u8,
    pub(crate) lambda_win: u16,
    pub(crate) y_win: k256::Scalar,
    pub(crate) rho: k256::Scalar,
    pub(crate) u_base: k256::ProjectivePoint,
    pub(crate) ciphertext_u: k256::ProjectivePoint,
    pub(crate) ciphertext_v: k256::ProjectivePoint,
    pub(crate) ciphertext: RWinCiphertextWitness,
    pub(crate) commitments: Vec<RWinCommitment>,
    pub(crate) alphas: Vec<k256::Scalar>,
    pub(crate) rs: Vec<k256::Scalar>,
    pub(crate) ts: Vec<k256::ProjectivePoint>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RWinUnopened {
    pub index: u32,
    pub alpha: ScalarBytes,
    pub s: ScalarBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpeningHiddenBaseProof {
    pub a1: PointBytes,
    pub a2: PointBytes,
    pub a3: PointBytes,
    pub a4: PointBytes,
    pub a5: PointBytes,
    pub a6: PointBytes,
    pub z_alpha: ScalarBytes,
    pub z_delta: ScalarBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RWinOpened {
    pub index: u32,
    pub r: ScalarBytes,
    pub t: PointBytes,
    pub u_alpha: PointBytes,
    pub t_u: PointBytes,
    pub t_g: PointBytes,
    pub proof: OpeningHiddenBaseProof,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpeningHiddenBaseBatchProof {
    pub a1: PointBytes,
    pub a2: PointBytes,
    pub a3: PointBytes,
    pub a4: PointBytes,
    pub a5: PointBytes,
    pub a6: PointBytes,
    pub z_alpha: ScalarBytes,
    pub z_delta: ScalarBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RWinOpenedBatched {
    pub index: u32,
    pub r: ScalarBytes,
    pub t: PointBytes,
    pub u_alpha: PointBytes,
    pub t_u: PointBytes,
    pub t_g: PointBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CutAndChooseRWinProof {
    pub ell: u8,
    pub lambda_win: u16,
    pub challenge: CutAndChooseChallenge,
    pub ciphertext: RWinCiphertextWitness,
    pub commitments: Vec<RWinCommitment>,
    pub opened: Vec<RWinOpened>,
    pub unopened: Vec<RWinUnopened>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CutAndChooseRWinProofBatched {
    pub ell: u8,
    pub lambda_win: u16,
    pub challenge: CutAndChooseChallenge,
    pub ciphertext: RWinCiphertextWitness,
    pub commitments: Vec<RWinCommitment>,
    pub opened: Vec<RWinOpenedBatched>,
    pub batch_proof: OpeningHiddenBaseBatchProof,
    pub unopened: Vec<RWinUnopened>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RWinProof {
    CutAndChoose(Box<CutAndChooseRWinProof>),
    CutAndChooseBatched(Box<CutAndChooseRWinProofBatched>),
    BulletproofGrothDet(BulletproofGrothDetProof),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupProofEnvelope {
    pub protocol_variant: ProtocolVariant,
    pub hg_scheme: HgScheme,
    pub hg_version: u16,
    pub hwin_version: u16,
    pub main_relation_version: u16,
    pub pi_main: RWinProof,
}
