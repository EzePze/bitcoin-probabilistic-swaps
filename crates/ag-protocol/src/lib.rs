mod codec;
mod dkg;
mod store;
mod types;
mod witness;

pub use codec::{
    append_protocol_message, append_transcript, decode_cbor, encode_cbor, log_state,
    new_persisted_session, now_unix,
};
pub use dkg::{
    PresignRound, aggregate_tmp_key, create_dkg_commit, create_dkg_share, presign_for_transaction,
    verify_dkg_share,
};
pub use store::SessionStore;
pub use types::{
    DealerEngine, DealerHello, DealerResp, DealerState, DkgCommit, DkgShare, GuessReq,
    MAX_BULLETPROOF_ELL, MAX_SUPPORTED_ELL, PROTOCOL_VERSION, PartyEngine, PartyHello, PartyState,
    PersistedSession, ProtocolError, SessionArtifacts, SessionParameters, SetupChallengeMsg,
    SetupCommitMsg, SetupMsg, TranscriptEnvelope, TranscriptFlow, TranscriptLabel,
    VerifiedDealerResponse,
};
pub use witness::{eval_rwin_witness, finalize_rwin_witness, make_rwin_guess_request};

use ag_crypto::{
    OprfClientState, PointBytes, derive_session_oprf_secret, elgamal_encrypt, elgamal_keygen,
    oprf_blind_eval, point_from_scalar,
};
use ag_proof::{
    CutAndChooseRWinProverState, ProofError, ProtocolVariant, REncStatement, REncWitness,
    RWinProof, RWinProveInput, SetupProofEnvelope, begin_rwin_cut_and_choose,
    cut_and_choose_batched_profile, cut_and_choose_profile, finish_rwin_cut_and_choose,
    finish_rwin_cut_and_choose_batched, groth_det_profile, prove_dlog, prove_renc,
    prove_setup_envelope, sample_cut_and_choose_challenge, verify_dlog, verify_renc,
    verify_rwin_cut_and_choose_batched_with_challenge, verify_rwin_cut_and_choose_commitment_round,
    verify_rwin_cut_and_choose_with_challenge, verify_setup_envelope,
};
use rand_core::CryptoRngCore;

fn validate_canonical_guess_bits(ell: u8, bits: &[u8]) -> Result<(), ProtocolError> {
    let width = (ell as usize).div_ceil(8);
    if bits.len() != width {
        return Err(ProtocolError::InvalidParameters);
    }
    if !ell.is_multiple_of(8) {
        let used = ell % 8;
        let mask = (1u8 << used) - 1;
        if bits[0] & !mask != 0 {
            return Err(ProtocolError::InvalidParameters);
        }
    }
    Ok(())
}

impl DealerEngine {
    pub fn new(
        params: SessionParameters,
        sk_d_pay: k256::Scalar,
        master_sk_d_oprf: k256::Scalar,
        y_tgt_bits: Vec<u8>,
    ) -> Result<Self, ProtocolError> {
        params.validate()?;
        validate_canonical_guess_bits(params.ell, &y_tgt_bits)?;
        let sk_d_oprf = derive_session_oprf_secret(&master_sk_d_oprf, &params.sid);
        Ok(Self {
            pk_d_pay: point_from_scalar(&sk_d_pay),
            pk_d_oprf: point_from_scalar(&sk_d_oprf),
            params,
            sk_d_pay,
            sk_d_oprf,
            y_tgt_bits,
            response_sent: std::cell::Cell::new(false),
        })
    }

    pub fn hello(&self, rng: &mut impl CryptoRngCore) -> DealerHello {
        DealerHello {
            version: PROTOCOL_VERSION,
            sid: self.params.sid,
            pk_d_pay_compressed: PointBytes::compressed(&self.pk_d_pay),
            pi_pk_d_pay: prove_dlog(
                &self.params.sid,
                b"AG/session/dlog/dealer/pay",
                &self.pk_d_pay,
                &self.sk_d_pay,
                rng,
            ),
            pk_d_oprf_compressed: PointBytes::compressed(&self.pk_d_oprf),
            pi_pk_d_oprf: prove_dlog(
                &self.params.sid,
                b"AG/session/dlog/dealer/oprf",
                &self.pk_d_oprf,
                &self.sk_d_oprf,
                rng,
            ),
            prize_value_sat: self.params.prize_value_sat,
            ticket_value_sat: self.params.ticket_value_sat,
            ell: self.params.ell,
            t_p_height: self.params.t_p_height,
            t_d_height: self.params.t_d_height,
        }
    }

    pub fn setup(
        &self,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(SetupMsg, k256::Scalar), ProtocolError> {
        if matches!(
            self.params.protocol_variant,
            ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched
        ) {
            return Err(ProtocolError::InvalidState);
        }
        let y_win = eval_rwin_witness(
            &self.params.sid,
            &self.sk_d_oprf,
            &self.y_tgt_bits,
            self.params.ell,
        )?;
        let y_win_point = point_from_scalar(&y_win);
        let envelope = prove_setup_envelope(
            RWinProveInput {
                protocol_variant: self.params.protocol_variant,
                sid: &self.params.sid,
                pk_d: &self.pk_d_oprf,
                y_win_point: &y_win_point,
                ell: self.params.ell,
                lambda_win: self.params.lambda_win,
                sk_d: &self.sk_d_oprf,
                y_tgt_bits: &self.y_tgt_bits,
            },
            rng,
        )?;
        Ok((
            SetupMsg {
                version: PROTOCOL_VERSION,
                sid: self.params.sid,
                hg_version: envelope.hg_version,
                hwin_version: envelope.hwin_version,
                main_relation_version: envelope.main_relation_version,
                y_win_point: PointBytes::compressed(&y_win_point),
                pi_win: envelope.pi_main,
            },
            y_win,
        ))
    }

    pub fn setup_commit(
        &self,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(SetupCommitMsg, CutAndChooseRWinProverState, k256::Scalar), ProtocolError> {
        let profile = match self.params.protocol_variant {
            ProtocolVariant::CutAndChoose => cut_and_choose_profile(),
            ProtocolVariant::CutAndChooseBatched => cut_and_choose_batched_profile(),
            ProtocolVariant::GrothDetBpV1 => return Err(ProtocolError::InvalidState),
        };
        let y_win = eval_rwin_witness(
            &self.params.sid,
            &self.sk_d_oprf,
            &self.y_tgt_bits,
            self.params.ell,
        )?;
        let y_win_point = point_from_scalar(&y_win);
        let (commitment, state) = begin_rwin_cut_and_choose(
            ag_proof::CutAndChooseProveInput {
                sid: &self.params.sid,
                pk_d: &self.pk_d_oprf,
                y_win_point: &y_win_point,
                ell: self.params.ell,
                lambda_win: self.params.lambda_win,
                sk_d: &self.sk_d_oprf,
                y_tgt_bits: &self.y_tgt_bits,
            },
            rng,
        )?;
        Ok((
            SetupCommitMsg {
                version: PROTOCOL_VERSION,
                sid: self.params.sid,
                hg_version: profile.hg_version,
                hwin_version: profile.hwin_version,
                main_relation_version: profile.main_relation_version,
                y_win_point: PointBytes::compressed(&y_win_point),
                pi_win_commitment: commitment,
            },
            state,
            y_win,
        ))
    }

    pub fn finish_setup(
        &self,
        setup_commit: &SetupCommitMsg,
        state: CutAndChooseRWinProverState,
        challenge: &SetupChallengeMsg,
        rng: &mut impl CryptoRngCore,
    ) -> Result<SetupMsg, ProtocolError> {
        if setup_commit.version != PROTOCOL_VERSION
            || challenge.version != PROTOCOL_VERSION
            || setup_commit.sid != self.params.sid
            || challenge.sid != self.params.sid
        {
            return Err(ProtocolError::InvalidParameters);
        }
        let pi_win = match self.params.protocol_variant {
            ProtocolVariant::CutAndChoose => RWinProof::CutAndChoose(Box::new(
                finish_rwin_cut_and_choose(state, &challenge.challenge, rng)?,
            )),
            ProtocolVariant::CutAndChooseBatched => RWinProof::CutAndChooseBatched(Box::new(
                finish_rwin_cut_and_choose_batched(state, &challenge.challenge, rng)?,
            )),
            ProtocolVariant::GrothDetBpV1 => return Err(ProtocolError::InvalidState),
        };
        Ok(SetupMsg {
            version: PROTOCOL_VERSION,
            sid: self.params.sid,
            hg_version: setup_commit.hg_version,
            hwin_version: setup_commit.hwin_version,
            main_relation_version: setup_commit.main_relation_version,
            y_win_point: setup_commit.y_win_point.clone(),
            pi_win,
        })
    }

    pub fn blinded_response(
        &self,
        req: &GuessReq,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(DealerResp, k256::Scalar), ProtocolError> {
        let (z_point, z_scalar) = elgamal_keygen(rng);
        self.blinded_response_with_z(req, z_point, z_scalar, rng)
    }

    pub fn blinded_response_with_z(
        &self,
        req: &GuessReq,
        z_point: k256::ProjectivePoint,
        z_scalar: k256::Scalar,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(DealerResp, k256::Scalar), ProtocolError> {
        if req.version != PROTOCOL_VERSION || req.sid != self.params.sid {
            return Err(ProtocolError::InvalidParameters);
        }
        let req_point = req.req_point.decode()?;
        if self.response_sent.get() {
            return Err(ProtocolError::InvalidState);
        }
        if point_from_scalar(&z_scalar) != z_point {
            return Err(ProtocolError::InvalidParameters);
        }
        let response = oprf_blind_eval(&self.sk_d_oprf, &req_point);
        let (ciphertext, alpha) = elgamal_encrypt(&z_point, &response, rng);
        let statement = REncStatement {
            sid: &self.params.sid,
            pk_d: &self.pk_d_oprf,
            z_point: &z_point,
            req: &req_point,
            ct: &ciphertext,
        };
        let witness = REncWitness {
            sk_d: &self.sk_d_oprf,
            alpha: &alpha,
        };
        let pi_enc = prove_renc(&statement, &witness, rng)?;
        self.response_sent.set(true);
        Ok((
            DealerResp {
                version: PROTOCOL_VERSION,
                sid: self.params.sid,
                z_point: PointBytes::compressed(&z_point),
                ciphertext,
                pi_enc,
            },
            z_scalar,
        ))
    }
}

impl PartyEngine {
    pub fn new(params: SessionParameters, sk_p: k256::Scalar) -> Result<Self, ProtocolError> {
        params.validate()?;
        Ok(Self {
            pk_p: point_from_scalar(&sk_p),
            params,
            sk_p,
        })
    }

    pub fn accept(
        &self,
        hello: &DealerHello,
        rng: &mut impl CryptoRngCore,
    ) -> Result<PartyHello, ProtocolError> {
        let pk_d_pay = hello.pk_d_pay_compressed.decode()?;
        let pk_d_oprf = hello.pk_d_oprf_compressed.decode()?;
        if hello.version != PROTOCOL_VERSION
            || hello.sid != self.params.sid
            || hello.ell != self.params.ell
            || hello.prize_value_sat != self.params.prize_value_sat
            || hello.ticket_value_sat != self.params.ticket_value_sat
            || hello.t_p_height != self.params.t_p_height
            || hello.t_d_height != self.params.t_d_height
        {
            return Err(ProtocolError::InvalidParameters);
        }
        if !verify_dlog(
            &self.params.sid,
            b"AG/session/dlog/dealer/pay",
            &pk_d_pay,
            &hello.pi_pk_d_pay,
        )? {
            return Err(ProtocolError::Proof(ProofError::VerificationFailed));
        }
        if !verify_dlog(
            &self.params.sid,
            b"AG/session/dlog/dealer/oprf",
            &pk_d_oprf,
            &hello.pi_pk_d_oprf,
        )? {
            return Err(ProtocolError::Proof(ProofError::VerificationFailed));
        }
        Ok(PartyHello {
            version: PROTOCOL_VERSION,
            sid: self.params.sid,
            pk_p_compressed: PointBytes::compressed(&self.pk_p),
            pi_pk_p: prove_dlog(
                &self.params.sid,
                b"AG/session/dlog/party",
                &self.pk_p,
                &self.sk_p,
                rng,
            ),
            accept: true,
        })
    }

    pub fn verify_setup(
        &self,
        dealer_oprf_pk: &k256::ProjectivePoint,
        setup: &SetupMsg,
    ) -> Result<k256::ProjectivePoint, ProtocolError> {
        if matches!(
            self.params.protocol_variant,
            ProtocolVariant::CutAndChoose | ProtocolVariant::CutAndChooseBatched
        ) {
            return Err(ProtocolError::InvalidState);
        }
        if setup.version != PROTOCOL_VERSION || setup.sid != self.params.sid {
            return Err(ProtocolError::InvalidParameters);
        }
        let y_win_point = setup.y_win_point.decode()?;
        let expected = match self.params.protocol_variant {
            ProtocolVariant::CutAndChoose => cut_and_choose_profile(),
            ProtocolVariant::CutAndChooseBatched => cut_and_choose_batched_profile(),
            ProtocolVariant::GrothDetBpV1 => groth_det_profile(),
        };
        if setup.hg_version != expected.hg_version
            || setup.hwin_version != expected.hwin_version
            || setup.main_relation_version != expected.main_relation_version
        {
            return Err(ProtocolError::InvalidParameters);
        }
        match (self.params.protocol_variant, &setup.pi_win) {
            (ProtocolVariant::CutAndChoose, RWinProof::CutAndChoose(proof))
                if proof.lambda_win == self.params.lambda_win => {}
            (ProtocolVariant::CutAndChooseBatched, RWinProof::CutAndChooseBatched(proof))
                if proof.lambda_win == self.params.lambda_win => {}
            (ProtocolVariant::GrothDetBpV1, RWinProof::BulletproofGrothDet(_)) => {}
            _ => return Err(ProtocolError::InvalidParameters),
        }
        let envelope = SetupProofEnvelope {
            protocol_variant: expected.protocol_variant,
            hg_scheme: expected.hg_scheme,
            hg_version: setup.hg_version,
            hwin_version: setup.hwin_version,
            main_relation_version: setup.main_relation_version,
            pi_main: setup.pi_win.clone(),
        };
        if !verify_setup_envelope(
            &self.params.sid,
            dealer_oprf_pk,
            &y_win_point,
            self.params.ell,
            &envelope,
        )? {
            return Err(ProtocolError::Proof(ProofError::VerificationFailed));
        }
        Ok(y_win_point)
    }

    pub fn challenge_setup(
        &self,
        dealer_oprf_pk: &k256::ProjectivePoint,
        setup_commit: &SetupCommitMsg,
        rng: &mut impl CryptoRngCore,
    ) -> Result<SetupChallengeMsg, ProtocolError> {
        if setup_commit.version != PROTOCOL_VERSION || setup_commit.sid != self.params.sid {
            return Err(ProtocolError::InvalidParameters);
        }
        let y_win_point = setup_commit.y_win_point.decode()?;
        let expected = match self.params.protocol_variant {
            ProtocolVariant::CutAndChoose => cut_and_choose_profile(),
            ProtocolVariant::CutAndChooseBatched => cut_and_choose_batched_profile(),
            ProtocolVariant::GrothDetBpV1 => return Err(ProtocolError::InvalidState),
        };
        if setup_commit.hg_version != expected.hg_version
            || setup_commit.hwin_version != expected.hwin_version
            || setup_commit.main_relation_version != expected.main_relation_version
            || setup_commit.pi_win_commitment.lambda_win != self.params.lambda_win
        {
            return Err(ProtocolError::InvalidParameters);
        }
        if !verify_rwin_cut_and_choose_commitment_round(
            &self.params.sid,
            dealer_oprf_pk,
            &y_win_point,
            &setup_commit.pi_win_commitment,
        )? {
            return Err(ProtocolError::Proof(ProofError::VerificationFailed));
        }
        Ok(SetupChallengeMsg {
            version: PROTOCOL_VERSION,
            sid: self.params.sid,
            challenge: sample_cut_and_choose_challenge(self.params.lambda_win, rng)?,
        })
    }

    pub fn verify_setup_with_challenge(
        &self,
        dealer_oprf_pk: &k256::ProjectivePoint,
        setup: &SetupMsg,
        challenge: &SetupChallengeMsg,
    ) -> Result<k256::ProjectivePoint, ProtocolError> {
        if setup.version != PROTOCOL_VERSION
            || challenge.version != PROTOCOL_VERSION
            || setup.sid != self.params.sid
            || challenge.sid != self.params.sid
        {
            return Err(ProtocolError::InvalidParameters);
        }
        let y_win_point = setup.y_win_point.decode()?;
        let expected = match self.params.protocol_variant {
            ProtocolVariant::CutAndChoose => cut_and_choose_profile(),
            ProtocolVariant::CutAndChooseBatched => cut_and_choose_batched_profile(),
            ProtocolVariant::GrothDetBpV1 => return self.verify_setup(dealer_oprf_pk, setup),
        };
        if setup.hg_version != expected.hg_version
            || setup.hwin_version != expected.hwin_version
            || setup.main_relation_version != expected.main_relation_version
        {
            return Err(ProtocolError::InvalidParameters);
        }
        let valid = match &setup.pi_win {
            RWinProof::CutAndChoose(proof)
                if self.params.protocol_variant == ProtocolVariant::CutAndChoose
                    && proof.lambda_win == self.params.lambda_win =>
            {
                verify_rwin_cut_and_choose_with_challenge(
                    &self.params.sid,
                    dealer_oprf_pk,
                    &y_win_point,
                    &challenge.challenge,
                    proof,
                )?
            }
            RWinProof::CutAndChooseBatched(proof)
                if self.params.protocol_variant == ProtocolVariant::CutAndChooseBatched
                    && proof.lambda_win == self.params.lambda_win =>
            {
                verify_rwin_cut_and_choose_batched_with_challenge(
                    &self.params.sid,
                    dealer_oprf_pk,
                    &y_win_point,
                    &challenge.challenge,
                    proof,
                )?
            }
            _ => return Err(ProtocolError::InvalidParameters),
        };
        if !valid {
            return Err(ProtocolError::Proof(ProofError::VerificationFailed));
        }
        Ok(y_win_point)
    }

    pub fn make_guess_request(
        &self,
        guess_bits: Vec<u8>,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(GuessReq, OprfClientState), ProtocolError> {
        validate_canonical_guess_bits(self.params.ell, &guess_bits)?;
        let (state, req_point) = make_rwin_guess_request(&guess_bits, self.params.ell, rng)?;
        Ok((
            GuessReq {
                version: PROTOCOL_VERSION,
                sid: self.params.sid,
                req_point: PointBytes::compressed(&req_point),
            },
            state,
        ))
    }

    pub fn verify_response(
        &self,
        dealer_oprf_pk: &k256::ProjectivePoint,
        guess_req: &GuessReq,
        response: &DealerResp,
    ) -> Result<VerifiedDealerResponse, ProtocolError> {
        if guess_req.version != PROTOCOL_VERSION
            || guess_req.sid != self.params.sid
            || response.version != PROTOCOL_VERSION
            || response.sid != self.params.sid
        {
            return Err(ProtocolError::InvalidParameters);
        }
        let z_point = response.z_point.decode()?;
        let req_point = guess_req.req_point.decode()?;
        let ciphertext = response.ciphertext.clone();
        let statement = REncStatement {
            sid: &self.params.sid,
            pk_d: dealer_oprf_pk,
            z_point: &z_point,
            req: &req_point,
            ct: &ciphertext,
        };
        if !verify_renc(&statement, &response.pi_enc)? {
            return Err(ProtocolError::Proof(ProofError::VerificationFailed));
        }
        Ok(VerifiedDealerResponse::PointElGamal {
            z_point,
            ciphertext,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ag_crypto::{derive_session_oprf_secret, sample_scalar};
    use rand_core::OsRng;
    use tempfile::NamedTempFile;

    fn test_params(sid: [u8; 32]) -> SessionParameters {
        SessionParameters {
            sid,
            prize_value_sat: 50_000,
            ticket_value_sat: 10_000,
            ell: 4,
            lambda_win: 0,
            protocol_variant: ProtocolVariant::GrothDetBpV1,
            t_p_height: 100,
            t_d_height: 200,
            fee_sat: 500,
        }
    }

    #[test]
    fn session_store_roundtrip() {
        let file = NamedTempFile::new().unwrap();
        let store = SessionStore::open(file.path()).unwrap();
        let params = test_params([9u8; 32]);
        let mut rng = OsRng;
        let sk_d_pay = sample_scalar(&mut rng);
        let sk_d_oprf = sample_scalar(&mut rng);
        let sk_p = sample_scalar(&mut rng);
        let mut session = new_persisted_session(
            params.clone(),
            &point_from_scalar(&sk_d_pay),
            &point_from_scalar(&sk_d_oprf),
            &point_from_scalar(&sk_p),
        );
        let pk_d_pay_compressed = session.pk_d_pay.clone();
        let pk_d_oprf_compressed = session.pk_d_oprf.clone();
        append_transcript(
            &mut session,
            TranscriptLabel::DealerHello,
            &DealerHello {
                version: PROTOCOL_VERSION,
                sid: params.sid,
                pk_d_pay_compressed,
                pi_pk_d_pay: prove_dlog(
                    &params.sid,
                    b"AG/session/dlog/dealer/pay",
                    &point_from_scalar(&sk_d_pay),
                    &sk_d_pay,
                    &mut rng,
                ),
                pk_d_oprf_compressed,
                pi_pk_d_oprf: prove_dlog(
                    &params.sid,
                    b"AG/session/dlog/dealer/oprf",
                    &point_from_scalar(&sk_d_oprf),
                    &sk_d_oprf,
                    &mut rng,
                ),
                prize_value_sat: params.prize_value_sat,
                ticket_value_sat: params.ticket_value_sat,
                ell: params.ell,
                t_p_height: params.t_p_height,
                t_d_height: params.t_d_height,
            },
        )
        .unwrap();
        store.persist(&session).unwrap();
        let loaded = store.load(&params.sid).unwrap().unwrap();
        assert_eq!(loaded.params, params);
        assert_eq!(loaded.transcript, session.transcript);
    }

    #[test]
    fn session_params_reject_stale_lambda_for_bulletproof() {
        let mut params = test_params([13u8; 32]);
        params.lambda_win = 64;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));
    }

    #[test]
    fn session_params_require_even_nonzero_lambda_for_cut_and_choose() {
        let mut params = test_params([14u8; 32]);
        params.protocol_variant = ProtocolVariant::CutAndChoose;
        params.lambda_win = 0;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));

        params.lambda_win = 7;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));

        params.lambda_win = ag_proof::MAX_CUT_AND_CHOOSE_LAMBDA_WIN + 2;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));

        params.lambda_win = 8;
        assert!(params.validate().is_ok());
    }

    #[test]
    fn session_params_apply_variant_specific_ell_caps() {
        let mut params = test_params([17u8; 32]);
        params.ell = ag_proof::CUT_AND_CHOOSE_MAX_ELL + 1;
        params.protocol_variant = ProtocolVariant::CutAndChoose;
        params.lambda_win = 8;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));

        params.protocol_variant = ProtocolVariant::GrothDetBpV1;
        params.lambda_win = 0;
        assert!(params.validate().is_ok());
    }

    #[test]
    fn session_params_reject_unsafe_timeouts_amounts_and_fees() {
        let mut params = test_params([18u8; 32]);
        params.t_d_height = params.t_p_height;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));

        let mut params = test_params([19u8; 32]);
        params.prize_value_sat = 0;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));

        let mut params = test_params([20u8; 32]);
        params.ticket_value_sat = 0;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));

        let mut params = test_params([21u8; 32]);
        params.fee_sat = params.ticket_value_sat;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));

        let mut params = test_params([22u8; 32]);
        params.fee_sat = params.prize_value_sat;
        assert!(matches!(
            params.validate(),
            Err(ProtocolError::InvalidParameters)
        ));
    }

    #[test]
    fn dealer_engine_rejects_noncanonical_target_high_bits() {
        let mut rng = OsRng;
        let mut params = test_params([15u8; 32]);
        params.ell = 13;

        assert!(matches!(
            DealerEngine::new(
                params,
                sample_scalar(&mut rng),
                sample_scalar(&mut rng),
                vec![0b1110_0000, 0],
            ),
            Err(ProtocolError::InvalidParameters)
        ));
    }

    #[test]
    fn party_engine_rejects_noncanonical_guess_high_bits() {
        let mut rng = OsRng;
        let mut params = test_params([16u8; 32]);
        params.ell = 13;
        let party = PartyEngine::new(params, sample_scalar(&mut rng)).unwrap();

        assert!(matches!(
            party.make_guess_request(vec![0b1110_0000, 0], &mut rng),
            Err(ProtocolError::InvalidParameters)
        ));
    }

    #[test]
    #[ignore = "expensive GrothDet Bulletproof proof generation"]
    fn negotiation_and_setup_roundtrip() {
        let mut rng = OsRng;
        let params = test_params([1u8; 32]);
        let sk_d_pay = sample_scalar(&mut rng);
        let sk_d_oprf = sk_d_pay;
        let dealer = DealerEngine::new(params.clone(), sk_d_pay, sk_d_oprf, vec![0x03]).unwrap();
        let party = PartyEngine::new(params.clone(), sample_scalar(&mut rng)).unwrap();
        let hello = dealer.hello(&mut rng);
        let party_hello = party.accept(&hello, &mut rng).unwrap();
        let pk_p = party_hello.pk_p_compressed.decode().unwrap();
        assert!(
            verify_dlog(
                &params.sid,
                b"AG/session/dlog/party",
                &pk_p,
                &party_hello.pi_pk_p
            )
            .unwrap()
        );
        let (setup, _) = dealer.setup(&mut rng).unwrap();
        assert!(party.verify_setup(&dealer.pk_d_oprf, &setup).is_ok());
    }

    #[test]
    fn cut_and_choose_variant_setup_and_verify_roundtrip() {
        let mut rng = OsRng;
        let mut params = test_params([10u8; 32]);
        params.protocol_variant = ProtocolVariant::CutAndChoose;
        params.lambda_win = ag_proof::DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN;
        let dealer = DealerEngine::new(
            params.clone(),
            sample_scalar(&mut rng),
            sample_scalar(&mut rng),
            vec![0x03],
        )
        .unwrap();
        let party = PartyEngine::new(params, sample_scalar(&mut rng)).unwrap();
        let (setup_commit, state, _) = dealer.setup_commit(&mut rng).unwrap();
        let setup_challenge = party
            .challenge_setup(&dealer.pk_d_oprf, &setup_commit, &mut rng)
            .unwrap();
        let setup = dealer
            .finish_setup(&setup_commit, state, &setup_challenge, &mut rng)
            .unwrap();
        let y_win_point = party
            .verify_setup_with_challenge(&dealer.pk_d_oprf, &setup, &setup_challenge)
            .unwrap();
        assert_eq!(y_win_point, setup.y_win_point.decode().unwrap());
    }

    #[test]
    fn cut_and_choose_batched_variant_setup_and_verify_roundtrip() {
        let mut rng = OsRng;
        let mut params = test_params([11u8; 32]);
        params.protocol_variant = ProtocolVariant::CutAndChooseBatched;
        params.lambda_win = ag_proof::DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN;
        let dealer = DealerEngine::new(
            params.clone(),
            sample_scalar(&mut rng),
            sample_scalar(&mut rng),
            vec![0x03],
        )
        .unwrap();
        let party = PartyEngine::new(params, sample_scalar(&mut rng)).unwrap();
        let (setup_commit, state, _) = dealer.setup_commit(&mut rng).unwrap();
        let setup_challenge = party
            .challenge_setup(&dealer.pk_d_oprf, &setup_commit, &mut rng)
            .unwrap();
        let setup = dealer
            .finish_setup(&setup_commit, state, &setup_challenge, &mut rng)
            .unwrap();
        let y_win_point = party
            .verify_setup_with_challenge(&dealer.pk_d_oprf, &setup, &setup_challenge)
            .unwrap();
        assert_eq!(y_win_point, setup.y_win_point.decode().unwrap());
    }

    #[test]
    fn cut_and_choose_setup_rejects_lambda_mismatch() {
        let mut rng = OsRng;
        let mut dealer_params = test_params([12u8; 32]);
        dealer_params.protocol_variant = ProtocolVariant::CutAndChoose;
        dealer_params.lambda_win = ag_proof::DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN;
        let mut party_params = dealer_params.clone();
        party_params.lambda_win = ag_proof::DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN + 2;
        let dealer = DealerEngine::new(
            dealer_params,
            sample_scalar(&mut rng),
            sample_scalar(&mut rng),
            vec![0x03],
        )
        .unwrap();
        let party = PartyEngine::new(party_params, sample_scalar(&mut rng)).unwrap();
        let (setup_commit, _state, _) = dealer.setup_commit(&mut rng).unwrap();
        assert!(matches!(
            party.challenge_setup(&dealer.pk_d_oprf, &setup_commit, &mut rng),
            Err(ProtocolError::InvalidParameters)
        ));
    }

    #[test]
    fn verify_dkg_share_rejects_commit_mismatch() {
        let mut rng = OsRng;
        let sid = [7u8; 32];
        let secret_share = sample_scalar(&mut rng);
        let public_share = point_from_scalar(&secret_share);
        let other_public_share = point_from_scalar(&sample_scalar(&mut rng));
        let share = create_dkg_share(
            &sid,
            &public_share,
            &secret_share,
            b"AG/session/dlog/tmp/test",
            &mut rng,
        );
        let wrong_commit = create_dkg_commit(&sid, &other_public_share);
        let result = verify_dkg_share(&sid, &wrong_commit, &share, b"AG/session/dlog/tmp/test");
        assert!(matches!(
            result,
            Err(ProtocolError::Proof(ProofError::VerificationFailed))
        ));
    }

    #[test]
    fn dealer_engine_derives_session_specific_oprf_key() {
        let mut rng = OsRng;
        let params = test_params([3u8; 32]);
        let sk_d_pay = sample_scalar(&mut rng);
        let master_sk_d_oprf = sample_scalar(&mut rng);
        let dealer =
            DealerEngine::new(params.clone(), sk_d_pay, master_sk_d_oprf, vec![0x03]).unwrap();
        let expected = derive_session_oprf_secret(&master_sk_d_oprf, &params.sid);
        assert_eq!(dealer.sk_d_oprf, expected);
        assert_eq!(dealer.pk_d_oprf, point_from_scalar(&expected));
    }

    #[test]
    fn dealer_engine_allows_only_one_response_per_session() {
        let mut rng = OsRng;
        let params = test_params([4u8; 32]);
        let dealer = DealerEngine::new(
            params.clone(),
            sample_scalar(&mut rng),
            sample_scalar(&mut rng),
            vec![0x03],
        )
        .unwrap();
        let party = PartyEngine::new(params, sample_scalar(&mut rng)).unwrap();
        let (guess_req, _) = party.make_guess_request(vec![0x02], &mut rng).unwrap();
        assert!(dealer.blinded_response(&guess_req, &mut rng).is_ok());
        assert!(matches!(
            dealer.blinded_response(&guess_req, &mut rng),
            Err(ProtocolError::InvalidState)
        ));
    }

    #[test]
    fn session_store_persists_response_served_flag() {
        let file = NamedTempFile::new().unwrap();
        let store = SessionStore::open(file.path()).unwrap();
        let params = test_params([5u8; 32]);
        let mut rng = OsRng;
        let mut session = new_persisted_session(
            params.clone(),
            &point_from_scalar(&sample_scalar(&mut rng)),
            &point_from_scalar(&sample_scalar(&mut rng)),
            &point_from_scalar(&sample_scalar(&mut rng)),
        );
        session.artifacts.response_served = true;
        store.persist(&session).unwrap();
        let loaded = store.load(&params.sid).unwrap().unwrap();
        assert!(loaded.artifacts.response_served);
    }

    #[test]
    fn session_store_appends_dealer_response_once() {
        let file = NamedTempFile::new().unwrap();
        let store = SessionStore::open(file.path()).unwrap();
        let params = test_params([6u8; 32]);
        let mut rng = OsRng;
        let dealer = DealerEngine::new(
            params.clone(),
            sample_scalar(&mut rng),
            sample_scalar(&mut rng),
            vec![0x03],
        )
        .unwrap();
        let party = PartyEngine::new(params.clone(), sample_scalar(&mut rng)).unwrap();
        let mut session = new_persisted_session(
            params.clone(),
            &dealer.pk_d_pay,
            &dealer.pk_d_oprf,
            &party.pk_p,
        );
        store.persist(&session).unwrap();

        let (guess_req, _) = party.make_guess_request(vec![0x02], &mut rng).unwrap();
        let (dealer_resp, _) = dealer.blinded_response(&guess_req, &mut rng).unwrap();
        session.artifacts.z_point = Some(dealer_resp.z_point.clone());
        session.artifacts.ciphertext = Some(dealer_resp.ciphertext.clone());
        session.artifacts.pi_enc = Some(dealer_resp.pi_enc.clone());
        let mut stale_session = session.clone();

        store
            .append_dealer_response_once(&mut session, &dealer_resp)
            .unwrap();
        let loaded = store.load(&params.sid).unwrap().unwrap();
        assert!(loaded.artifacts.response_served);
        assert_eq!(
            loaded
                .transcript
                .iter()
                .filter(|entry| entry.step == TranscriptLabel::DealerResponse)
                .count(),
            1
        );
        assert!(matches!(
            store.append_dealer_response_once(&mut stale_session, &dealer_resp),
            Err(ProtocolError::InvalidState)
        ));
    }

    #[test]
    #[ignore = "expensive GrothDet Bulletproof proof generation"]
    fn groth_det_variant_setup_and_verify_roundtrip() {
        let mut rng = OsRng;
        let mut params = test_params([9u8; 32]);
        params.ell = 32;
        let dealer = DealerEngine::new(
            params.clone(),
            sample_scalar(&mut rng),
            sample_scalar(&mut rng),
            vec![0x12, 0x34, 0x56, 0x78],
        )
        .unwrap();
        let party = PartyEngine::new(params, sample_scalar(&mut rng)).unwrap();
        let (setup, _) = dealer.setup(&mut rng).unwrap();
        let y_win_point = party.verify_setup(&dealer.pk_d_oprf, &setup).unwrap();
        assert_eq!(y_win_point, setup.y_win_point.decode().unwrap());
    }
}
