use std::cell::Cell;

use ag_chain::LockOutput;
use ag_crypto::{
    CryptoError, ElGamalCiphertext, OprfClientState, PointBytes, PreSignature, SessionId,
};
use ag_proof::{
    CUT_AND_CHOOSE_MAX_ELL, CutAndChooseChallenge, CutAndChooseRWinCommitmentRound, DLogProof,
    MAX_CUT_AND_CHOOSE_LAMBDA_WIN, ProofError, ProtocolVariant, REncProof, RWinProof,
};
use ag_rwin_core::RwinCoreError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 6;
pub const MAX_BULLETPROOF_ELL: u8 = 128;
pub const MAX_SUPPORTED_ELL: u8 = MAX_BULLETPROOF_ELL;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("proof error: {0}")]
    Proof(#[from] ProofError),
    #[error("relation error: {0}")]
    RwinCore(#[from] RwinCoreError),
    #[error("persistence error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("serialization error")]
    Serialization,
    #[error("invalid parameters")]
    InvalidParameters,
    #[error("unexpected state transition")]
    InvalidState,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionParameters {
    pub sid: SessionId,
    pub prize_value_sat: u64,
    pub ticket_value_sat: u64,
    pub ell: u8,
    pub lambda_win: u16,
    pub protocol_variant: ProtocolVariant,
    pub t_p_height: u32,
    pub t_d_height: u32,
    pub fee_sat: u64,
}

impl SessionParameters {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.ell == 0
            || self.t_p_height == 0
            || self.t_d_height == 0
            || self.t_d_height <= self.t_p_height
            || self.prize_value_sat == 0
            || self.ticket_value_sat == 0
            || self.fee_sat >= self.prize_value_sat
            || self.fee_sat >= self.ticket_value_sat
        {
            return Err(ProtocolError::InvalidParameters);
        }
        match self.protocol_variant {
            ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched
                if self.ell > CUT_AND_CHOOSE_MAX_ELL
                    || self.lambda_win == 0
                    || !self.lambda_win.is_multiple_of(2) =>
            {
                return Err(ProtocolError::InvalidParameters);
            }
            ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched
                if self.lambda_win > MAX_CUT_AND_CHOOSE_LAMBDA_WIN =>
            {
                return Err(ProtocolError::InvalidParameters);
            }
            ProtocolVariant::GrothDetBpV1
                if self.ell > MAX_BULLETPROOF_ELL || self.lambda_win != 0 =>
            {
                return Err(ProtocolError::InvalidParameters);
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum DealerState {
    Init,
    Negotiated,
    SetupSent,
    Frozen,
    FundingReady,
    Presigned,
    TicketClaimBroadcast,
    PrizeRefunded,
    Completed,
    Aborted,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum PartyState {
    Init,
    Negotiated,
    SetupVerified,
    Frozen,
    RequestSent,
    Presigned,
    TicketObserved,
    Won,
    Lost,
    PrizeClaimBroadcast,
    TicketRefunded,
    Aborted,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DealerHello {
    pub version: u16,
    pub sid: SessionId,
    pub pk_d_pay_compressed: PointBytes,
    pub pi_pk_d_pay: DLogProof,
    pub pk_d_oprf_compressed: PointBytes,
    pub pi_pk_d_oprf: DLogProof,
    pub prize_value_sat: u64,
    pub ticket_value_sat: u64,
    pub ell: u8,
    pub t_p_height: u32,
    pub t_d_height: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PartyHello {
    pub version: u16,
    pub sid: SessionId,
    pub pk_p_compressed: PointBytes,
    pub pi_pk_p: DLogProof,
    pub accept: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupMsg {
    pub version: u16,
    pub sid: SessionId,
    pub hg_version: u16,
    pub hwin_version: u16,
    pub main_relation_version: u16,
    pub y_win_point: PointBytes,
    pub pi_win: RWinProof,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupCommitMsg {
    pub version: u16,
    pub sid: SessionId,
    pub hg_version: u16,
    pub hwin_version: u16,
    pub main_relation_version: u16,
    pub y_win_point: PointBytes,
    pub pi_win_commitment: CutAndChooseRWinCommitmentRound,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetupChallengeMsg {
    pub version: u16,
    pub sid: SessionId,
    pub challenge: CutAndChooseChallenge,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuessReq {
    pub version: u16,
    pub sid: SessionId,
    pub req_point: PointBytes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DealerResp {
    pub version: u16,
    pub sid: SessionId,
    pub z_point: PointBytes,
    pub ciphertext: ElGamalCiphertext,
    pub pi_enc: REncProof,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DkgCommit {
    pub version: u16,
    pub sid: SessionId,
    pub commit_hash: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DkgShare {
    pub version: u16,
    pub sid: SessionId,
    pub pubkey: PointBytes,
    pub pi_dlog: DLogProof,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum TranscriptFlow {
    DealerToParty,
    PartyToDealer,
    Local,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum TranscriptLabel {
    DealerHello,
    PartyHello,
    SetupCommit,
    SetupChallenge,
    Setup,
    GuessRequest,
    DealerResponse,
    DealerDkgCommit,
    PartyDkgCommit,
    DealerDkgShare,
    PartyDkgShare,
    Pktmp,
    LockOutputD,
    LockOutputP,
    TxDPrepared,
    TxPPrepared,
    PresignPartialPd,
    PresigPd,
    PresignPartialDp,
    PresigDp,
    TxPdFinal,
    OprfResult,
    TxDpFinal,
    TxRefundPFinal,
    TxRefundDFinal,
    RegtestSummary,
}

impl TranscriptLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DealerHello => "dealer_hello",
            Self::PartyHello => "party_hello",
            Self::SetupCommit => "setup_commit",
            Self::SetupChallenge => "setup_challenge",
            Self::Setup => "setup",
            Self::GuessRequest => "guess_request",
            Self::DealerResponse => "dealer_response",
            Self::DealerDkgCommit => "dealer_dkg_commit",
            Self::PartyDkgCommit => "party_dkg_commit",
            Self::DealerDkgShare => "dealer_dkg_share",
            Self::PartyDkgShare => "party_dkg_share",
            Self::Pktmp => "pktmp",
            Self::LockOutputD => "lock_output_d",
            Self::LockOutputP => "lock_output_p",
            Self::TxDPrepared => "tx_d_prepared",
            Self::TxPPrepared => "tx_p_prepared",
            Self::PresignPartialPd => "presign_partial_pd",
            Self::PresigPd => "presig_pd",
            Self::PresignPartialDp => "presign_partial_dp",
            Self::PresigDp => "presig_dp",
            Self::TxPdFinal => "tx_pd_final",
            Self::OprfResult => "oprf_result",
            Self::TxDpFinal => "tx_dp_final",
            Self::TxRefundPFinal => "tx_refund_p_final",
            Self::TxRefundDFinal => "tx_refund_d_final",
            Self::RegtestSummary => "regtest_summary",
        }
    }
}

impl std::fmt::Display for TranscriptLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TranscriptEnvelope {
    pub step: TranscriptLabel,
    pub flow: TranscriptFlow,
    pub message_type: TranscriptLabel,
    pub wire_bytes: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SessionArtifacts {
    pub y_win_point: Option<PointBytes>,
    pub pi_win: Option<RWinProof>,
    pub guess_bits: Option<Vec<u8>>,
    pub req_point: Option<PointBytes>,
    pub oprf_state: Option<OprfClientState>,
    pub z_point: Option<PointBytes>,
    pub ciphertext: Option<ElGamalCiphertext>,
    pub pi_enc: Option<REncProof>,
    #[serde(default)]
    pub response_served: bool,
    pub presig_dp: Option<PreSignature>,
    pub presig_pd: Option<PreSignature>,
    pub lock_d: Option<LockOutput>,
    pub lock_p: Option<LockOutput>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedSession {
    pub params: SessionParameters,
    pub dealer_state: DealerState,
    pub party_state: PartyState,
    pub pk_d_pay: PointBytes,
    pub pk_d_oprf: PointBytes,
    pub pk_p: PointBytes,
    pub artifacts: SessionArtifacts,
    pub transcript: Vec<TranscriptEnvelope>,
    pub updated_at_unix: i64,
}

#[derive(Debug)]
pub struct DealerEngine {
    pub params: SessionParameters,
    pub sk_d_pay: k256::Scalar,
    pub pk_d_pay: k256::ProjectivePoint,
    pub sk_d_oprf: k256::Scalar,
    pub pk_d_oprf: k256::ProjectivePoint,
    pub y_tgt_bits: Vec<u8>,
    pub(crate) response_sent: Cell<bool>,
}

#[derive(Debug)]
pub struct PartyEngine {
    pub params: SessionParameters,
    pub sk_p: k256::Scalar,
    pub pk_p: k256::ProjectivePoint,
}

#[derive(Clone, Debug)]
pub enum VerifiedDealerResponse {
    PointElGamal {
        z_point: k256::ProjectivePoint,
        ciphertext: ElGamalCiphertext,
    },
}
