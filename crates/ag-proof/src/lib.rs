mod cut_and_choose;
mod dlog;
mod fs;
mod ln_link;
mod renc;
mod rwin;
mod types;

pub use cut_and_choose::{
    begin_rwin_cut_and_choose, finish_rwin_cut_and_choose, finish_rwin_cut_and_choose_batched,
    prove_ciphertext_or_relation, prove_opening_hidden_base, prove_opening_hidden_base_batched,
    sample_cut_and_choose_challenge, validate_lambda_win, verify_ciphertext_or_relation,
    verify_opening_hidden_base, verify_opening_hidden_base_batched, verify_rwin_cut_and_choose,
    verify_rwin_cut_and_choose_batched, verify_rwin_cut_and_choose_batched_with_challenge,
    verify_rwin_cut_and_choose_commitment_round, verify_rwin_cut_and_choose_with_challenge,
};
pub use dlog::{prove_dlog, verify_dlog};
pub use ln_link::{
    Groth16ArtifactManifest, Groth16Artifacts, HTLC_DLOG_LINK_CIRCUIT_ID,
    HTLC_DLOG_LINK_PUBLIC_INPUTS, HTLC_DLOG_LINK_SCHEME, HTLC_DLOG_LINK_STATEMENT_BYTES,
    HtlcDlogLinkBench, HtlcDlogLinkProof, LIGHTNING_PRIZE_LINK_ROLE, LIGHTNING_TICKET_LINK_ROLE,
    LightningDlogSha256LinkStatement, LightningDlogSha256LinkWitness, artifact_manifest,
    default_groth16_artifacts, payment_hash_for_scalar, prove_lightning_dlog_sha256_link,
    prove_lightning_dlog_sha256_link_groth16, read_artifact_manifest, verify_artifact_manifest,
    verify_lightning_dlog_sha256_link, verify_lightning_dlog_sha256_link_groth16,
    verify_verifying_key_against_manifest,
};
pub use renc::{REncStatement, REncWitness, prove_renc, verify_renc};
pub use rwin::{prove_rwin, prove_setup_envelope, verify_rwin, verify_setup_envelope};
pub use types::{
    CUT_AND_CHOOSE_BATCHED_RWIN_RELATION_VERSION, CUT_AND_CHOOSE_HWIN_VERSION,
    CUT_AND_CHOOSE_MAX_ELL, CUT_AND_CHOOSE_RWIN_RELATION_VERSION, CiphertextOrBranchProof,
    CiphertextOrProof, CiphertextOrStatement, CiphertextOrWitness, CutAndChooseChallenge,
    CutAndChooseProveInput, CutAndChooseRWinCommitmentRound, CutAndChooseRWinProof,
    CutAndChooseRWinProofBatched, CutAndChooseRWinProverState, DEFAULT_CUT_AND_CHOOSE_LAMBDA_WIN,
    DLogProof, LightningDlogSha256LinkProof, MAX_CUT_AND_CHOOSE_LAMBDA_WIN,
    OpeningHiddenBaseBatchProof, OpeningHiddenBaseOutput, OpeningHiddenBaseProof,
    OpeningHiddenBaseProveStatement, OpeningHiddenBaseStatement, OpeningHiddenBaseWitness,
    PointREncProof, ProofError, ProtocolProfile, ProtocolVariant, REncProof, RWinCiphertextWitness,
    RWinCommitment, RWinOpened, RWinOpenedBatched, RWinProof, RWinProveInput, RWinUnopened,
    SetupProofEnvelope, cut_and_choose_batched_profile, cut_and_choose_profile, groth_det_profile,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ag_crypto::{elgamal_encrypt, point_from_scalar, sample_scalar};
    use rand_core::OsRng;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn dlog_roundtrip() {
        let mut rng = OsRng;
        let sid = [7u8; 32];
        let sk = sample_scalar(&mut rng);
        let pk = point_from_scalar(&sk);
        let proof = prove_dlog(&sid, b"AG/test/dlog", &pk, &sk, &mut rng);
        assert!(verify_dlog(&sid, b"AG/test/dlog", &pk, &proof).unwrap());
    }

    #[test]
    fn renc_roundtrip() {
        let mut rng = OsRng;
        let sid = [1u8; 32];
        let sk_d = sample_scalar(&mut rng);
        let pk_d = point_from_scalar(&sk_d);
        let (z_point, _) = ag_crypto::elgamal_keygen(&mut rng);
        let (_, req) = ag_crypto::oprf_req(&[0x0a, 0x0b], &mut rng);
        let res = ag_crypto::oprf_blind_eval(&sk_d, &req);
        let (ct, alpha) = elgamal_encrypt(&z_point, &res, &mut rng);
        let statement = REncStatement {
            sid: &sid,
            pk_d: &pk_d,
            z_point: &z_point,
            req: &req,
            ct: &ct,
        };
        let witness = REncWitness {
            sk_d: &sk_d,
            alpha: &alpha,
        };
        let proof = prove_renc(&statement, &witness, &mut rng).unwrap();
        assert!(verify_renc(&statement, &proof).unwrap());
    }

    #[test]
    #[ignore = "requires target/ln-link-groth16 artifacts from scripts/build_artifacts.sh"]
    fn lightning_link_groth16_wrapper_roundtrip() {
        let mut rng = OsRng;
        let sid = [33u8; 32];
        let scalar = sample_scalar(&mut rng);
        let point = point_from_scalar(&scalar);
        let payment_hash = payment_hash_for_scalar(&scalar);
        let statement = LightningDlogSha256LinkStatement {
            sid: &sid,
            role: LIGHTNING_TICKET_LINK_ROLE,
            point: &point,
            payment_hash: &payment_hash,
        };
        let witness = LightningDlogSha256LinkWitness { scalar: &scalar };
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let work_dir = std::env::current_dir()
            .expect("cwd")
            .join(format!("target/ln-link-groth16/ag-proof-test-{nonce}"));
        let artifacts = default_groth16_artifacts();
        let proof =
            prove_lightning_dlog_sha256_link_groth16(&statement, &witness, &artifacts, &work_dir)
                .expect("prove");

        assert!(verify_lightning_dlog_sha256_link(&statement, &proof).expect("verify"));

        let wrong_statement = LightningDlogSha256LinkStatement {
            sid: &sid,
            role: LIGHTNING_PRIZE_LINK_ROLE,
            point: &point,
            payment_hash: &payment_hash,
        };
        assert!(
            !verify_lightning_dlog_sha256_link(&wrong_statement, &proof)
                .expect("wrong role verify")
        );
    }

    #[test]
    #[ignore = "expensive groth-det Bulletproof setup proof generation"]
    fn groth_det_setup_envelope_roundtrip_small_ell() {
        let mut rng = OsRng;
        let sid = [14u8; 32];
        let sk = sample_scalar(&mut rng);
        let pk = point_from_scalar(&sk);
        let y = vec![0x12, 0x34, 0x56, 0x78];
        let y_win = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &y, 32).unwrap();
        let y_win_point = point_from_scalar(&y_win);
        let envelope = prove_setup_envelope(
            RWinProveInput {
                protocol_variant: ProtocolVariant::GrothDetBpV1,
                sid: &sid,
                pk_d: &pk,
                y_win_point: &y_win_point,
                ell: 32,
                lambda_win: 0,
                sk_d: &sk,
                y_tgt_bits: &y,
            },
            &mut rng,
        )
        .unwrap();
        assert!(verify_setup_envelope(&sid, &pk, &y_win_point, 32, &envelope).unwrap());
    }

    #[test]
    fn setup_envelope_rejects_prover_chosen_cut_and_choose_challenge() {
        let mut rng = OsRng;
        let sid = [44u8; 32];
        let sk = sample_scalar(&mut rng);
        let pk = point_from_scalar(&sk);
        let y = ag_crypto::fixed_width_bits(3, 4);
        let y_win = ag_rwin_core::groth_det_oprf_eval(&sid, &sk, &y, 4).unwrap();
        let y_win_point = point_from_scalar(&y_win);
        let input = RWinProveInput {
            protocol_variant: ProtocolVariant::CutAndChoose,
            sid: &sid,
            pk_d: &pk,
            y_win_point: &y_win_point,
            ell: 4,
            lambda_win: 8,
            sk_d: &sk,
            y_tgt_bits: &y,
        };
        assert!(matches!(
            prove_setup_envelope(input, &mut rng),
            Err(ProofError::InvalidParameter)
        ));

        let one_shot = crate::cut_and_choose::prove_rwin_cut_and_choose(
            CutAndChooseProveInput {
                sid: &sid,
                pk_d: &pk,
                y_win_point: &y_win_point,
                ell: 4,
                lambda_win: 8,
                sk_d: &sk,
                y_tgt_bits: &y,
            },
            &mut rng,
        )
        .unwrap();
        let profile = cut_and_choose_profile();
        let envelope = SetupProofEnvelope {
            protocol_variant: profile.protocol_variant,
            hg_scheme: profile.hg_scheme,
            hg_version: profile.hg_version,
            hwin_version: profile.hwin_version,
            main_relation_version: profile.main_relation_version,
            pi_main: RWinProof::CutAndChoose(Box::new(one_shot)),
        };
        assert!(matches!(
            verify_setup_envelope(&sid, &pk, &y_win_point, 4, &envelope),
            Err(ProofError::InvalidParameter)
        ));
    }
}
