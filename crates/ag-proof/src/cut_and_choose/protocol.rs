use ag_crypto::{PointBytes, ScalarBytes, SessionId, point_from_scalar, sample_scalar};
use ag_rwin_core::groth_det_oprf_eval;

use crate::{
    CiphertextOrStatement, CiphertextOrWitness, CutAndChooseChallenge, CutAndChooseProveInput,
    CutAndChooseRWinCommitmentRound, CutAndChooseRWinProof, CutAndChooseRWinProofBatched,
    CutAndChooseRWinProverState, OpeningHiddenBaseProveStatement, OpeningHiddenBaseStatement,
    OpeningHiddenBaseWitness, ProofError, RWinCiphertextWitness, RWinCommitment, RWinOpened,
    RWinUnopened,
};

use super::{
    ciphertext_or::{prove_ciphertext_or_relation, verify_ciphertext_or_relation},
    common::{
        candidate_table, commitment_matches_opening, cut_and_choose_u_base,
        opened_indexes_match_selection, sample_half_challenge, unopened_indexes_are_complement,
        unopened_response_matches, validate_half_challenge,
    },
    opening::{
        prove_opening_hidden_base, prove_opening_hidden_base_batched, verify_opening_hidden_base,
        verify_opening_hidden_base_batched,
    },
};

#[cfg(test)]
pub fn prove_rwin_cut_and_choose(
    input: CutAndChooseProveInput<'_>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<CutAndChooseRWinProof, ProofError> {
    let (_, state) = begin_rwin_cut_and_choose(input, rng)?;
    let challenge = sample_cut_and_choose_challenge(state.lambda_win, rng)?;
    finish_rwin_cut_and_choose(state, &challenge, rng)
}

pub fn validate_lambda_win(lambda_win: u16) -> Result<(), ProofError> {
    if lambda_win == 0
        || !lambda_win.is_multiple_of(2)
        || lambda_win > crate::MAX_CUT_AND_CHOOSE_LAMBDA_WIN
    {
        return Err(ProofError::InvalidParameter);
    }
    Ok(())
}

pub fn sample_cut_and_choose_challenge(
    lambda_win: u16,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<CutAndChooseChallenge, ProofError> {
    sample_half_challenge(lambda_win as usize, rng)
}

pub fn begin_rwin_cut_and_choose(
    input: CutAndChooseProveInput<'_>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<(CutAndChooseRWinCommitmentRound, CutAndChooseRWinProverState), ProofError> {
    let CutAndChooseProveInput {
        sid,
        pk_d,
        y_win_point,
        ell,
        lambda_win,
        sk_d,
        y_tgt_bits,
    } = input;
    validate_lambda_win(lambda_win)?;
    let y_win = groth_det_oprf_eval(sid, sk_d, y_tgt_bits, ell as u16)?;
    if point_from_scalar(&y_win) != *y_win_point {
        return Err(ProofError::VerificationFailed);
    }

    let candidate_table = candidate_table(ell)?;
    let target_index = candidate_table
        .index_by_bits
        .get(y_tgt_bits)
        .copied()
        .ok_or(ProofError::InvalidParameter)?;
    let h = candidate_table.points[target_index];
    let rho = sample_scalar(rng);
    let m = h * *sk_d;
    let u_base = cut_and_choose_u_base();
    let ciphertext_u = u_base * rho;
    let ciphertext_v = m + point_from_scalar(&rho);
    let ciphertext_proof = prove_ciphertext_or_relation(
        CiphertextOrStatement {
            sid,
            pk: pk_d,
            u_base: &u_base,
            u_rho: &ciphertext_u,
            v: &ciphertext_v,
            ell,
        },
        CiphertextOrWitness {
            sk: sk_d,
            rho: &rho,
            y_bits: y_tgt_bits,
        },
        rng,
    )?;
    let ciphertext = RWinCiphertextWitness {
        u: PointBytes::compressed(&ciphertext_u),
        v: PointBytes::compressed(&ciphertext_v),
        proof: ciphertext_proof,
    };

    let mut alphas = Vec::with_capacity(lambda_win as usize);
    let mut rs = Vec::with_capacity(lambda_win as usize);
    let mut ts = Vec::with_capacity(lambda_win as usize);
    let mut commitments = Vec::with_capacity(lambda_win as usize);
    for _ in 0..lambda_win {
        let alpha = sample_scalar(rng);
        let r = sample_scalar(rng);
        let a_point = point_from_scalar(&alpha);
        let t = m * alpha;
        let u = ag_crypto::h_point(&t).add(&r);
        let r_commit = point_from_scalar(&r);
        alphas.push(alpha);
        rs.push(r);
        ts.push(t);
        commitments.push(RWinCommitment {
            u: ScalarBytes::encode(&u),
            r_commit: PointBytes::compressed(&r_commit),
            a_point: PointBytes::compressed(&a_point),
        });
    }

    let round = CutAndChooseRWinCommitmentRound {
        ell,
        lambda_win,
        ciphertext: ciphertext.clone(),
        commitments: commitments.clone(),
    };
    let state = CutAndChooseRWinProverState {
        sid: *sid,
        ell,
        lambda_win,
        y_win,
        rho,
        u_base,
        ciphertext_u,
        ciphertext_v,
        ciphertext,
        commitments,
        alphas,
        rs,
        ts,
    };

    Ok((round, state))
}

pub fn verify_rwin_cut_and_choose_commitment_round(
    sid: &SessionId,
    pk_d: &k256::ProjectivePoint,
    y_win_point: &k256::ProjectivePoint,
    round: &CutAndChooseRWinCommitmentRound,
) -> Result<bool, ProofError> {
    validate_lambda_win(round.lambda_win)?;
    if round.commitments.len() != round.lambda_win as usize
        || round.ciphertext.proof.ell != round.ell
    {
        return Ok(false);
    }
    let u_base = cut_and_choose_u_base();
    let ciphertext_u = round.ciphertext.u.decode()?;
    let ciphertext_v = round.ciphertext.v.decode()?;
    verify_ciphertext_or_relation(
        sid,
        pk_d,
        &u_base,
        &ciphertext_u,
        &ciphertext_v,
        &round.ciphertext.proof,
    )
    .map(|valid| valid && *y_win_point != k256::ProjectivePoint::IDENTITY)
}

pub fn finish_rwin_cut_and_choose(
    state: CutAndChooseRWinProverState,
    challenge: &CutAndChooseChallenge,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<CutAndChooseRWinProof, ProofError> {
    let selection_set = validate_half_challenge(state.commitments.len(), challenge)?;
    let opened = challenge
        .selected
        .iter()
        .map(|index| {
            let index = *index as usize;
            let a_point = state.commitments[index].a_point.decode()?;
            let opening = prove_opening_hidden_base(
                OpeningHiddenBaseProveStatement {
                    sid: &state.sid,
                    u_base: &state.u_base,
                    u_rho: &state.ciphertext_u,
                    x: &state.ciphertext_v,
                    a: &a_point,
                    y: &state.ts[index],
                },
                OpeningHiddenBaseWitness {
                    alpha: &state.alphas[index],
                    rho: &state.rho,
                },
                rng,
            )?;
            Ok::<RWinOpened, ProofError>(RWinOpened {
                index: index as u32,
                r: ScalarBytes::encode(&state.rs[index]),
                t: PointBytes::compressed(&state.ts[index]),
                u_alpha: PointBytes::compressed(&opening.u_alpha),
                t_u: PointBytes::compressed(&opening.t_u),
                t_g: PointBytes::compressed(&opening.t_g),
                proof: opening.proof,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut unopened = Vec::with_capacity(state.commitments.len() - challenge.selected.len());
    for index in 0..state.commitments.len() {
        if selection_set.contains(&index) {
            continue;
        }
        let s = state.rs[index].add(&state.y_win);
        unopened.push(RWinUnopened {
            index: index as u32,
            alpha: ScalarBytes::encode(&state.alphas[index]),
            s: ScalarBytes::encode(&s),
        });
    }

    Ok(CutAndChooseRWinProof {
        ell: state.ell,
        lambda_win: state.lambda_win,
        challenge: challenge.clone(),
        ciphertext: state.ciphertext,
        commitments: state.commitments,
        opened,
        unopened,
    })
}

pub fn verify_rwin_cut_and_choose(
    sid: &SessionId,
    pk_d: &k256::ProjectivePoint,
    y_win_point: &k256::ProjectivePoint,
    proof: &CutAndChooseRWinProof,
) -> Result<bool, ProofError> {
    verify_rwin_cut_and_choose_with_challenge(sid, pk_d, y_win_point, &proof.challenge, proof)
}

pub fn verify_rwin_cut_and_choose_with_challenge(
    sid: &SessionId,
    pk_d: &k256::ProjectivePoint,
    y_win_point: &k256::ProjectivePoint,
    challenge: &CutAndChooseChallenge,
    proof: &CutAndChooseRWinProof,
) -> Result<bool, ProofError> {
    if proof.lambda_win == 0
        || !proof.lambda_win.is_multiple_of(2)
        || proof.commitments.len() != proof.lambda_win as usize
    {
        return Ok(false);
    }
    let u_base = cut_and_choose_u_base();
    let ciphertext_u = proof.ciphertext.u.decode()?;
    let ciphertext_v = proof.ciphertext.v.decode()?;
    if proof.ciphertext.proof.ell != proof.ell {
        return Ok(false);
    }
    if !verify_ciphertext_or_relation(
        sid,
        pk_d,
        &u_base,
        &ciphertext_u,
        &ciphertext_v,
        &proof.ciphertext.proof,
    )? {
        return Ok(false);
    }

    if &proof.challenge != challenge {
        return Ok(false);
    }
    let selection_set = validate_half_challenge(proof.commitments.len(), challenge)?;
    if proof.opened.len() != selection_set.len()
        || proof.unopened.len() != proof.commitments.len() - selection_set.len()
    {
        return Ok(false);
    }
    if !opened_indexes_match_selection(
        proof.opened.iter().map(|item| item.index as usize),
        &selection_set,
    ) {
        return Ok(false);
    }
    if !unopened_indexes_are_complement(
        proof.unopened.iter().map(|item| item.index as usize),
        &selection_set,
        proof.commitments.len(),
    ) {
        return Ok(false);
    }

    let opened_valid = proof
        .opened
        .iter()
        .map(|opened| {
            let index = opened.index as usize;
            let commitment = proof
                .commitments
                .get(index)
                .ok_or(ProofError::VerificationFailed)?;
            let r = opened.r.decode()?;
            let t = opened.t.decode()?;
            let a_point = commitment.a_point.decode()?;
            let u_alpha = opened.u_alpha.decode()?;
            let t_u = opened.t_u.decode()?;
            let t_g = opened.t_g.decode()?;
            Ok::<bool, ProofError>(
                commitment_matches_opening(commitment, &r, &t)?
                    && verify_opening_hidden_base(
                        OpeningHiddenBaseStatement {
                            sid,
                            u_base: &u_base,
                            u_rho: &ciphertext_u,
                            x: &ciphertext_v,
                            a: &a_point,
                            y: &t,
                            u_alpha: &u_alpha,
                            t_u: &t_u,
                            t_g: &t_g,
                        },
                        &opened.proof,
                    )?,
            )
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .all(|item| item);
    if !opened_valid {
        return Ok(false);
    }

    let unopened_valid = proof
        .unopened
        .iter()
        .map(|closed| {
            let commitment = proof
                .commitments
                .get(closed.index as usize)
                .ok_or(ProofError::VerificationFailed)?;
            let alpha = closed.alpha.decode()?;
            let s = closed.s.decode()?;
            unopened_response_matches(commitment, y_win_point, &alpha, &s)
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .all(|item| item);

    Ok(unopened_valid)
}

#[cfg(test)]
pub fn prove_rwin_cut_and_choose_batched(
    input: CutAndChooseProveInput<'_>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<CutAndChooseRWinProofBatched, ProofError> {
    let (_, state) = begin_rwin_cut_and_choose(input, rng)?;
    let challenge = sample_cut_and_choose_challenge(state.lambda_win, rng)?;
    finish_rwin_cut_and_choose_batched(state, &challenge, rng)
}

pub fn finish_rwin_cut_and_choose_batched(
    state: CutAndChooseRWinProverState,
    challenge: &CutAndChooseChallenge,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<CutAndChooseRWinProofBatched, ProofError> {
    let selection_set = validate_half_challenge(state.commitments.len(), challenge)?;
    let members = challenge
        .selected
        .iter()
        .map(|index| {
            let index = *index as usize;
            let a_point = state.commitments[index].a_point.decode()?;
            Ok::<_, ProofError>((
                index as u32,
                a_point,
                state.ts[index],
                state.rs[index],
                state.alphas[index],
            ))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (opened, batch_proof) = prove_opening_hidden_base_batched(
        &state.sid,
        &state.u_base,
        &state.ciphertext_u,
        &state.ciphertext_v,
        &members,
        &state.rho,
        rng,
    )?;

    let mut unopened = Vec::with_capacity(state.commitments.len() - challenge.selected.len());
    for index in 0..state.commitments.len() {
        if selection_set.contains(&index) {
            continue;
        }
        let s = state.rs[index].add(&state.y_win);
        unopened.push(RWinUnopened {
            index: index as u32,
            alpha: ScalarBytes::encode(&state.alphas[index]),
            s: ScalarBytes::encode(&s),
        });
    }

    Ok(CutAndChooseRWinProofBatched {
        ell: state.ell,
        lambda_win: state.lambda_win,
        challenge: challenge.clone(),
        ciphertext: state.ciphertext,
        commitments: state.commitments,
        opened,
        batch_proof,
        unopened,
    })
}

pub fn verify_rwin_cut_and_choose_batched(
    sid: &SessionId,
    pk_d: &k256::ProjectivePoint,
    y_win_point: &k256::ProjectivePoint,
    proof: &CutAndChooseRWinProofBatched,
) -> Result<bool, ProofError> {
    verify_rwin_cut_and_choose_batched_with_challenge(
        sid,
        pk_d,
        y_win_point,
        &proof.challenge,
        proof,
    )
}

pub fn verify_rwin_cut_and_choose_batched_with_challenge(
    sid: &SessionId,
    pk_d: &k256::ProjectivePoint,
    y_win_point: &k256::ProjectivePoint,
    challenge: &CutAndChooseChallenge,
    proof: &CutAndChooseRWinProofBatched,
) -> Result<bool, ProofError> {
    if proof.lambda_win == 0
        || !proof.lambda_win.is_multiple_of(2)
        || proof.commitments.len() != proof.lambda_win as usize
    {
        return Ok(false);
    }
    let u_base = cut_and_choose_u_base();
    let ciphertext_u = proof.ciphertext.u.decode()?;
    let ciphertext_v = proof.ciphertext.v.decode()?;
    if proof.ciphertext.proof.ell != proof.ell {
        return Ok(false);
    }
    if !verify_ciphertext_or_relation(
        sid,
        pk_d,
        &u_base,
        &ciphertext_u,
        &ciphertext_v,
        &proof.ciphertext.proof,
    )? {
        return Ok(false);
    }

    if &proof.challenge != challenge {
        return Ok(false);
    }
    let selection_set = validate_half_challenge(proof.commitments.len(), challenge)?;
    if proof.opened.len() != selection_set.len()
        || proof.unopened.len() != proof.commitments.len() - selection_set.len()
    {
        return Ok(false);
    }
    if !opened_indexes_match_selection(
        proof.opened.iter().map(|item| item.index as usize),
        &selection_set,
    ) {
        return Ok(false);
    }
    if !unopened_indexes_are_complement(
        proof.unopened.iter().map(|item| item.index as usize),
        &selection_set,
        proof.commitments.len(),
    ) {
        return Ok(false);
    }

    let opened_members_valid = proof
        .opened
        .iter()
        .map(|opened| {
            let commitment = proof
                .commitments
                .get(opened.index as usize)
                .ok_or(ProofError::VerificationFailed)?;
            let r = opened.r.decode()?;
            let t = opened.t.decode()?;
            commitment_matches_opening(commitment, &r, &t)
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .all(|item| item);
    if !opened_members_valid {
        return Ok(false);
    }
    if !verify_opening_hidden_base_batched(
        sid,
        &u_base,
        &ciphertext_u,
        &ciphertext_v,
        &proof.commitments,
        &proof.opened,
        &proof.batch_proof,
    )? {
        return Ok(false);
    }

    let unopened_valid = proof
        .unopened
        .iter()
        .map(|closed| {
            let commitment = proof
                .commitments
                .get(closed.index as usize)
                .ok_or(ProofError::VerificationFailed)?;
            let alpha = closed.alpha.decode()?;
            let s = closed.s.decode()?;
            unopened_response_matches(commitment, y_win_point, &alpha, &s)
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .all(|item| item);

    Ok(unopened_valid)
}
