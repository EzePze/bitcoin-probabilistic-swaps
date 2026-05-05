use ag_crypto::{PointBytes, ScalarBytes, fixed_width_bits, point_from_scalar, sample_scalar};
use ag_rwin_core::groth_det_oprf_eval;
use rand_core::OsRng;

use crate::{CutAndChooseProveInput, ProofError, RWinProof};

use super::{
    common::candidate_table, finish_rwin_cut_and_choose, prove_rwin_cut_and_choose,
    prove_rwin_cut_and_choose_batched, sample_cut_and_choose_challenge, verify_rwin_cut_and_choose,
    verify_rwin_cut_and_choose_batched, verify_rwin_cut_and_choose_with_challenge,
};

#[test]
fn candidate_table_rejects_ell_above_cut_and_choose_cap() {
    assert!(matches!(
        candidate_table(crate::CUT_AND_CHOOSE_MAX_ELL + 1),
        Err(ProofError::InvalidParameter)
    ));
}

#[test]
fn rwin_cut_and_choose_roundtrip_small_ell() {
    let mut rng = OsRng;
    let sid = [0x61; 32];
    let sk = sample_scalar(&mut rng);
    let pk = point_from_scalar(&sk);
    let y = fixed_width_bits(6, 4);
    let y_win = groth_det_oprf_eval(&sid, &sk, &y, 4).unwrap();
    let y_win_point = point_from_scalar(&y_win);
    let proof = prove_rwin_cut_and_choose(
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
    assert!(verify_rwin_cut_and_choose(&sid, &pk, &y_win_point, &proof).unwrap());
}

#[test]
fn rwin_cut_and_choose_uses_explicit_verifier_challenge() {
    let mut rng = OsRng;
    let sid = [0x64; 32];
    let sk = sample_scalar(&mut rng);
    let pk = point_from_scalar(&sk);
    let y = fixed_width_bits(2, 4);
    let y_win = groth_det_oprf_eval(&sid, &sk, &y, 4).unwrap();
    let y_win_point = point_from_scalar(&y_win);
    let (_round, state) = super::begin_rwin_cut_and_choose(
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
    let challenge = sample_cut_and_choose_challenge(8, &mut rng).unwrap();
    let proof = finish_rwin_cut_and_choose(state, &challenge, &mut rng).unwrap();
    assert!(
        verify_rwin_cut_and_choose_with_challenge(&sid, &pk, &y_win_point, &challenge, &proof)
            .unwrap()
    );

    let mut wrong_challenge = challenge.clone();
    wrong_challenge.selected.swap(0, 1);
    assert!(
        !verify_rwin_cut_and_choose_with_challenge(
            &sid,
            &pk,
            &y_win_point,
            &wrong_challenge,
            &proof
        )
        .unwrap()
    );
}

#[test]
fn rwin_cut_and_choose_batched_roundtrip_small_ell() {
    let mut rng = OsRng;
    let sid = [0x62; 32];
    let sk = sample_scalar(&mut rng);
    let pk = point_from_scalar(&sk);
    let y = fixed_width_bits(5, 4);
    let y_win = groth_det_oprf_eval(&sid, &sk, &y, 4).unwrap();
    let y_win_point = point_from_scalar(&y_win);
    let proof = prove_rwin_cut_and_choose_batched(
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
    assert!(verify_rwin_cut_and_choose_batched(&sid, &pk, &y_win_point, &proof).unwrap());
}

#[test]
fn rwin_cut_and_choose_batched_rejects_tg_tamper() {
    let mut rng = OsRng;
    let sid = [0x65; 32];
    let sk = sample_scalar(&mut rng);
    let pk = point_from_scalar(&sk);
    let y = fixed_width_bits(7, 4);
    let y_win = groth_det_oprf_eval(&sid, &sk, &y, 4).unwrap();
    let y_win_point = point_from_scalar(&y_win);
    let mut proof = prove_rwin_cut_and_choose_batched(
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
    let tampered = point_from_scalar(&sample_scalar(&mut rng));
    proof.opened[0].t_g = PointBytes::compressed(&tampered);
    assert!(!verify_rwin_cut_and_choose_batched(&sid, &pk, &y_win_point, &proof).unwrap());
}

fn cut_and_choose_fixture() -> (
    ag_crypto::SessionId,
    k256::ProjectivePoint,
    k256::ProjectivePoint,
    crate::CutAndChooseRWinProof,
    crate::CutAndChooseRWinProofBatched,
) {
    let mut rng = OsRng;
    let sid = [0x66; 32];
    let sk = sample_scalar(&mut rng);
    let pk = point_from_scalar(&sk);
    let y = fixed_width_bits(9, 4);
    let y_win = groth_det_oprf_eval(&sid, &sk, &y, 4).unwrap();
    let y_win_point = point_from_scalar(&y_win);
    let input = CutAndChooseProveInput {
        sid: &sid,
        pk_d: &pk,
        y_win_point: &y_win_point,
        ell: 4,
        lambda_win: 8,
        sk_d: &sk,
        y_tgt_bits: &y,
    };
    let proof = prove_rwin_cut_and_choose(input, &mut rng).unwrap();
    let batched = prove_rwin_cut_and_choose_batched(input, &mut rng).unwrap();
    (sid, pk, y_win_point, proof, batched)
}

#[test]
fn rwin_cut_and_choose_rejects_unopened_commitment_tamper() {
    let mut rng = OsRng;
    let (sid, pk, y_win_point, proof, batched) = cut_and_choose_fixture();
    assert!(verify_rwin_cut_and_choose(&sid, &pk, &y_win_point, &proof).unwrap());
    assert!(verify_rwin_cut_and_choose_batched(&sid, &pk, &y_win_point, &batched).unwrap());

    let mutate_vanilla = |mut proof: crate::CutAndChooseRWinProof,
                          mutation: &mut dyn FnMut(&mut RWinProof)| {
        let mut wrapped = RWinProof::CutAndChoose(Box::new(proof));
        mutation(&mut wrapped);
        match wrapped {
            RWinProof::CutAndChoose(inner) => {
                proof = *inner;
                assert!(!verify_rwin_cut_and_choose(&sid, &pk, &y_win_point, &proof).unwrap());
            }
            _ => unreachable!(),
        }
    };

    let mutate_batched = |mut proof: crate::CutAndChooseRWinProofBatched,
                          mutation: &mut dyn FnMut(&mut RWinProof)| {
        let mut wrapped = RWinProof::CutAndChooseBatched(Box::new(proof));
        mutation(&mut wrapped);
        match wrapped {
            RWinProof::CutAndChooseBatched(inner) => {
                proof = *inner;
                assert!(
                    !verify_rwin_cut_and_choose_batched(&sid, &pk, &y_win_point, &proof).unwrap()
                );
            }
            _ => unreachable!(),
        }
    };

    let mut mutate_s = |wrapped: &mut RWinProof| match wrapped {
        RWinProof::CutAndChoose(proof) => {
            proof.unopened[0].s = ScalarBytes::encode(&sample_scalar(&mut rng));
        }
        RWinProof::CutAndChooseBatched(proof) => {
            proof.unopened[0].s = ScalarBytes::encode(&sample_scalar(&mut rng));
        }
        _ => unreachable!(),
    };
    mutate_vanilla(proof.clone(), &mut mutate_s);
    mutate_batched(batched.clone(), &mut mutate_s);

    let mut mutate_r = |wrapped: &mut RWinProof| match wrapped {
        RWinProof::CutAndChoose(proof) => {
            let index = proof.unopened[0].index as usize;
            proof.commitments[index].r_commit =
                PointBytes::compressed(&point_from_scalar(&sample_scalar(&mut rng)));
        }
        RWinProof::CutAndChooseBatched(proof) => {
            let index = proof.unopened[0].index as usize;
            proof.commitments[index].r_commit =
                PointBytes::compressed(&point_from_scalar(&sample_scalar(&mut rng)));
        }
        _ => unreachable!(),
    };
    mutate_vanilla(proof.clone(), &mut mutate_r);
    mutate_batched(batched.clone(), &mut mutate_r);

    let mut mutate_a = |wrapped: &mut RWinProof| match wrapped {
        RWinProof::CutAndChoose(proof) => {
            let index = proof.unopened[0].index as usize;
            proof.commitments[index].a_point =
                PointBytes::compressed(&point_from_scalar(&sample_scalar(&mut rng)));
        }
        RWinProof::CutAndChooseBatched(proof) => {
            let index = proof.unopened[0].index as usize;
            proof.commitments[index].a_point =
                PointBytes::compressed(&point_from_scalar(&sample_scalar(&mut rng)));
        }
        _ => unreachable!(),
    };
    mutate_vanilla(proof, &mut mutate_a);
    mutate_batched(batched, &mut mutate_a);
}

#[test]
fn rwin_cut_and_choose_rejects_tg_tamper() {
    let mut rng = OsRng;
    let sid = [0x63; 32];
    let sk = sample_scalar(&mut rng);
    let pk = point_from_scalar(&sk);
    let y = fixed_width_bits(3, 4);
    let y_win = groth_det_oprf_eval(&sid, &sk, &y, 4).unwrap();
    let y_win_point = point_from_scalar(&y_win);
    let mut proof = prove_rwin_cut_and_choose(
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
    let tampered = point_from_scalar(&sample_scalar(&mut rng));
    proof.opened[0].t_g = PointBytes::compressed(&tampered);
    assert!(!verify_rwin_cut_and_choose(&sid, &pk, &y_win_point, &proof).unwrap());
}
