use ag_crypto::{
    PointBytes, ScalarBytes, SessionId, encode_len_prefixed, point_from_scalar,
    point_to_compressed, sample_scalar,
};

use crate::{
    CiphertextOrBranchProof, CiphertextOrProof, CiphertextOrStatement, CiphertextOrWitness,
    ProofError,
};

use super::common::{CandidateTable, candidate_table, ciphertext_or_statement_bytes};

type BranchFirstMessages = (
    [u8; 33],
    [u8; 33],
    [u8; 33],
    [u8; 33],
    [u8; 33],
    k256::Scalar,
);

fn reconstruct_ciphertext_or_branch_messages(
    u_base: &k256::ProjectivePoint,
    pk: &k256::ProjectivePoint,
    u_rho: &k256::ProjectivePoint,
    v: &k256::ProjectivePoint,
    h: &k256::ProjectivePoint,
    branch: &CiphertextOrBranchProof,
) -> Result<BranchFirstMessages, ProofError> {
    let m_point = branch.m_point.decode()?;
    let challenge = branch.challenge.decode()?;
    let z_sk = branch.z_sk.decode()?;
    let z_rho = branch.z_rho.decode()?;
    let a1 = point_from_scalar(&z_sk) - (*pk * challenge);
    let a2 = (*h * z_sk) - (m_point * challenge);
    let a3 = (*u_base * z_rho) - (*u_rho * challenge);
    let a4 = point_from_scalar(&z_rho) - ((*v - m_point) * challenge);
    Ok((
        point_to_compressed(&m_point),
        point_to_compressed(&a1),
        point_to_compressed(&a2),
        point_to_compressed(&a3),
        point_to_compressed(&a4),
        challenge,
    ))
}

fn prove_ciphertext_or_relation_with_table(
    statement: CiphertextOrStatement<'_>,
    witness: CiphertextOrWitness<'_>,
    candidates: &CandidateTable,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<CiphertextOrProof, ProofError> {
    let real_index = candidates
        .index_by_bits
        .get(witness.y_bits)
        .copied()
        .ok_or(ProofError::InvalidParameter)?;
    let mut branches = Vec::with_capacity(candidates.bits.len());
    let mut first_messages = Vec::with_capacity(candidates.bits.len() * 5 * 33);
    let real_h = candidates.points[real_index];
    let real_m = real_h * *witness.sk;
    let t_sk = sample_scalar(rng);
    let t_rho = sample_scalar(rng);
    let mut simulated_sum = k256::Scalar::ZERO;

    for index in 0..candidates.bits.len() {
        let h = candidates.points[index];
        if index == real_index {
            let a1 = point_from_scalar(&t_sk);
            let a2 = h * t_sk;
            let a3 = *statement.u_base * t_rho;
            let a4 = point_from_scalar(&t_rho);
            first_messages.extend_from_slice(&point_to_compressed(&real_m));
            first_messages.extend_from_slice(&point_to_compressed(&a1));
            first_messages.extend_from_slice(&point_to_compressed(&a2));
            first_messages.extend_from_slice(&point_to_compressed(&a3));
            first_messages.extend_from_slice(&point_to_compressed(&a4));
            branches.push(CiphertextOrBranchProof {
                m_point: PointBytes::compressed(&real_m),
                challenge: ScalarBytes([0u8; 32]),
                z_sk: ScalarBytes([0u8; 32]),
                z_rho: ScalarBytes([0u8; 32]),
            });
        } else {
            let challenge = sample_scalar(rng);
            let z_sk = sample_scalar(rng);
            let z_rho = sample_scalar(rng);
            let mu = sample_scalar(rng);
            let m_point = h * mu;
            let a1 = point_from_scalar(&z_sk) - (*statement.pk * challenge);
            let a2 = (h * z_sk) - (m_point * challenge);
            let a3 = (*statement.u_base * z_rho) - (*statement.u_rho * challenge);
            let a4 = point_from_scalar(&z_rho) - ((*statement.v - m_point) * challenge);
            simulated_sum = simulated_sum.add(&challenge);
            first_messages.extend_from_slice(&point_to_compressed(&m_point));
            first_messages.extend_from_slice(&point_to_compressed(&a1));
            first_messages.extend_from_slice(&point_to_compressed(&a2));
            first_messages.extend_from_slice(&point_to_compressed(&a3));
            first_messages.extend_from_slice(&point_to_compressed(&a4));
            branches.push(CiphertextOrBranchProof {
                m_point: PointBytes::compressed(&m_point),
                challenge: ScalarBytes::encode(&challenge),
                z_sk: ScalarBytes::encode(&z_sk),
                z_rho: ScalarBytes::encode(&z_rho),
            });
        }
    }

    let global = ag_crypto::hash_scalar(
        b"AG/Rwin/ciphertext-or/cut-and-choose",
        &encode_len_prefixed(&[
            statement.sid,
            &ciphertext_or_statement_bytes(&statement),
            &first_messages,
        ]),
    );
    let real_challenge = global.sub(&simulated_sum);
    let real_z_sk = t_sk.add(&real_challenge.mul(witness.sk));
    let real_z_rho = t_rho.add(&real_challenge.mul(witness.rho));
    branches[real_index].challenge = ScalarBytes::encode(&real_challenge);
    branches[real_index].z_sk = ScalarBytes::encode(&real_z_sk);
    branches[real_index].z_rho = ScalarBytes::encode(&real_z_rho);

    Ok(CiphertextOrProof {
        ell: statement.ell,
        branches,
    })
}

pub fn prove_ciphertext_or_relation(
    statement: CiphertextOrStatement<'_>,
    witness: CiphertextOrWitness<'_>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<CiphertextOrProof, ProofError> {
    let candidates = candidate_table(statement.ell)?;
    prove_ciphertext_or_relation_with_table(statement, witness, candidates.as_ref(), rng)
}

pub fn verify_ciphertext_or_relation(
    sid: &SessionId,
    pk: &k256::ProjectivePoint,
    u_base: &k256::ProjectivePoint,
    u_rho: &k256::ProjectivePoint,
    v: &k256::ProjectivePoint,
    proof: &CiphertextOrProof,
) -> Result<bool, ProofError> {
    let candidates = candidate_table(proof.ell)?;
    if candidates.bits.len() != proof.branches.len() {
        return Ok(false);
    }

    let mut first_messages = Vec::with_capacity(proof.branches.len() * 5 * 33);
    let mut challenges = Vec::with_capacity(proof.branches.len());
    for (index, branch) in proof.branches.iter().enumerate() {
        let h = candidates.points[index];
        let (m_point, a1, a2, a3, a4, challenge) =
            reconstruct_ciphertext_or_branch_messages(u_base, pk, u_rho, v, &h, branch)?;
        first_messages.extend_from_slice(&m_point);
        first_messages.extend_from_slice(&a1);
        first_messages.extend_from_slice(&a2);
        first_messages.extend_from_slice(&a3);
        first_messages.extend_from_slice(&a4);
        challenges.push(challenge);
    }

    let expected_global = ag_crypto::hash_scalar(
        b"AG/Rwin/ciphertext-or/cut-and-choose",
        &encode_len_prefixed(&[
            sid,
            &ciphertext_or_statement_bytes(&CiphertextOrStatement {
                sid,
                pk,
                u_base,
                u_rho,
                v,
                ell: proof.ell,
            }),
            &first_messages,
        ]),
    );
    let sum = challenges
        .iter()
        .fold(k256::Scalar::ZERO, |acc, c| acc.add(c));
    Ok(sum == expected_global)
}
