use ag_crypto::{
    ScalarBytes, SessionId, encode_len_prefixed, encode_u32, hash_scalar, hash_scalar_nonzero,
    point_from_scalar, point_to_compressed, sample_scalar,
};
use k256::elliptic_curve::ops::LinearCombinationExt as _;

use crate::{
    OpeningHiddenBaseBatchProof, OpeningHiddenBaseOutput, OpeningHiddenBaseProof,
    OpeningHiddenBaseProveStatement, OpeningHiddenBaseStatement, OpeningHiddenBaseWitness,
    ProofError, RWinCommitment, RWinOpenedBatched,
};

use super::common::{opening_batch_member_bytes, opening_statement_bytes};

#[derive(Clone, Copy)]
struct DecodedOpeningBatchMember {
    a: k256::ProjectivePoint,
    t: k256::ProjectivePoint,
    u_alpha: k256::ProjectivePoint,
    t_u: k256::ProjectivePoint,
    t_g: k256::ProjectivePoint,
}

fn msm(terms: &[(k256::ProjectivePoint, k256::Scalar)]) -> k256::ProjectivePoint {
    k256::ProjectivePoint::lincomb_ext(terms)
}

pub fn prove_opening_hidden_base(
    statement: OpeningHiddenBaseProveStatement<'_>,
    witness: OpeningHiddenBaseWitness<'_>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<OpeningHiddenBaseOutput, ProofError> {
    let delta = witness.rho.mul(witness.alpha);
    let u_alpha = *statement.u_base * *witness.alpha;
    let t_u = *statement.u_rho * *witness.alpha;
    let t_g = point_from_scalar(&delta);
    let t_alpha = sample_scalar(rng);
    let t_delta = sample_scalar(rng);
    let a1 = point_from_scalar(&t_alpha);
    let a2 = *statement.u_base * t_alpha;
    let a3 = *statement.u_rho * t_alpha;
    let a4 = *statement.x * t_alpha;
    let a5 = *statement.u_base * t_delta;
    let a6 = point_from_scalar(&t_delta);
    let first_messages = encode_len_prefixed(&[
        &point_to_compressed(&a1),
        &point_to_compressed(&a2),
        &point_to_compressed(&a3),
        &point_to_compressed(&a4),
        &point_to_compressed(&a5),
        &point_to_compressed(&a6),
    ]);
    let proof_statement = OpeningHiddenBaseStatement {
        sid: statement.sid,
        u_base: statement.u_base,
        u_rho: statement.u_rho,
        x: statement.x,
        a: statement.a,
        y: statement.y,
        u_alpha: &u_alpha,
        t_u: &t_u,
        t_g: &t_g,
    };
    let challenge = hash_scalar(
        b"AG/Rwin/open-hidden-base/cut-and-choose",
        &encode_len_prefixed(&[
            statement.sid,
            &opening_statement_bytes(&proof_statement),
            &first_messages,
        ]),
    );
    let z_alpha = t_alpha.add(&challenge.mul(witness.alpha));
    let z_delta = t_delta.add(&challenge.mul(&delta));
    Ok(OpeningHiddenBaseOutput {
        u_alpha,
        t_u,
        t_g,
        proof: OpeningHiddenBaseProof {
            a1: ag_crypto::PointBytes::compressed(&a1),
            a2: ag_crypto::PointBytes::compressed(&a2),
            a3: ag_crypto::PointBytes::compressed(&a3),
            a4: ag_crypto::PointBytes::compressed(&a4),
            a5: ag_crypto::PointBytes::compressed(&a5),
            a6: ag_crypto::PointBytes::compressed(&a6),
            z_alpha: ScalarBytes::encode(&z_alpha),
            z_delta: ScalarBytes::encode(&z_delta),
        },
    })
}

pub fn verify_opening_hidden_base(
    statement: OpeningHiddenBaseStatement<'_>,
    proof: &OpeningHiddenBaseProof,
) -> Result<bool, ProofError> {
    let a1 = proof.a1.decode()?;
    let a2 = proof.a2.decode()?;
    let a3 = proof.a3.decode()?;
    let a4 = proof.a4.decode()?;
    let a5 = proof.a5.decode()?;
    let a6 = proof.a6.decode()?;
    let z_alpha = proof.z_alpha.decode()?;
    let z_delta = proof.z_delta.decode()?;
    let first_messages = encode_len_prefixed(&[
        &proof.a1.0,
        &proof.a2.0,
        &proof.a3.0,
        &proof.a4.0,
        &proof.a5.0,
        &proof.a6.0,
    ]);
    let challenge = hash_scalar(
        b"AG/Rwin/open-hidden-base/cut-and-choose",
        &encode_len_prefixed(&[
            statement.sid,
            &opening_statement_bytes(&statement),
            &first_messages,
        ]),
    );
    Ok(
        point_from_scalar(&z_alpha) == a1 + (*statement.a * challenge)
            && (*statement.u_base * z_alpha) == a2 + (*statement.u_alpha * challenge)
            && (*statement.u_rho * z_alpha) == a3 + (*statement.t_u * challenge)
            && (*statement.x * z_alpha) == a4 + ((*statement.y + *statement.t_g) * challenge)
            && (*statement.u_base * z_delta) == a5 + (*statement.t_u * challenge)
            && point_from_scalar(&z_delta) == a6 + (*statement.t_g * challenge),
    )
}

fn opening_batch_challenge(
    sid: &SessionId,
    u_base: &k256::ProjectivePoint,
    u_rho: &k256::ProjectivePoint,
    x: &k256::ProjectivePoint,
    members: &[RWinOpenedBatched],
    a_points: &[k256::ProjectivePoint],
) -> Result<k256::Scalar, ProofError> {
    let mut bytes = Vec::new();
    for (member, a_point) in members.iter().zip(a_points.iter()) {
        let t = member.t.decode()?;
        let u_alpha = member.u_alpha.decode()?;
        let t_u = member.t_u.decode()?;
        let t_g = member.t_g.decode()?;
        bytes.extend_from_slice(&opening_batch_member_bytes(
            member.index,
            a_point,
            &t,
            &u_alpha,
            &t_u,
            &t_g,
        ));
    }
    Ok(hash_scalar_nonzero(
        b"AG/Rwin/open-hidden-base/cut-and-choose/batch-base",
        &encode_len_prefixed(&[
            sid,
            &point_to_compressed(u_base),
            &point_to_compressed(u_rho),
            &point_to_compressed(x),
            &bytes,
        ]),
    ))
}

fn decode_opening_batch_members(
    sid: &SessionId,
    u_base: &k256::ProjectivePoint,
    u_rho: &k256::ProjectivePoint,
    x: &k256::ProjectivePoint,
    commitments: &[RWinCommitment],
    openings: &[RWinOpenedBatched],
) -> Result<(Vec<DecodedOpeningBatchMember>, k256::Scalar), ProofError> {
    let mut members = Vec::with_capacity(openings.len());
    let mut challenge_bytes = Vec::new();
    for opening in openings {
        let commitment = commitments
            .get(opening.index as usize)
            .ok_or(ProofError::VerificationFailed)?;
        let member = DecodedOpeningBatchMember {
            a: commitment.a_point.decode()?,
            t: opening.t.decode()?,
            u_alpha: opening.u_alpha.decode()?,
            t_u: opening.t_u.decode()?,
            t_g: opening.t_g.decode()?,
        };
        challenge_bytes.extend_from_slice(&opening_batch_member_bytes(
            opening.index,
            &member.a,
            &member.t,
            &member.u_alpha,
            &member.t_u,
            &member.t_g,
        ));
        members.push(member);
    }
    let batch_base = hash_scalar_nonzero(
        b"AG/Rwin/open-hidden-base/cut-and-choose/batch-base",
        &encode_len_prefixed(&[
            sid,
            &point_to_compressed(u_base),
            &point_to_compressed(u_rho),
            &point_to_compressed(x),
            &challenge_bytes,
        ]),
    );
    Ok((members, batch_base))
}

pub fn prove_opening_hidden_base_batched(
    sid: &SessionId,
    u_base: &k256::ProjectivePoint,
    u_rho: &k256::ProjectivePoint,
    x: &k256::ProjectivePoint,
    members: &[(
        u32,
        k256::ProjectivePoint,
        k256::ProjectivePoint,
        k256::Scalar,
        k256::Scalar,
    )],
    rho: &k256::Scalar,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<(Vec<RWinOpenedBatched>, OpeningHiddenBaseBatchProof), ProofError> {
    if members.is_empty() {
        return Err(ProofError::InvalidParameter);
    }

    let mut openings = Vec::with_capacity(members.len());
    let mut a_points = Vec::with_capacity(members.len());
    for (index, a_point, t_point, r_scalar, alpha) in members {
        let delta = rho.mul(alpha);
        openings.push(RWinOpenedBatched {
            index: *index,
            r: ScalarBytes::encode(r_scalar),
            t: ag_crypto::PointBytes::compressed(t_point),
            u_alpha: ag_crypto::PointBytes::compressed(&(*u_base * *alpha)),
            t_u: ag_crypto::PointBytes::compressed(&(*u_rho * *alpha)),
            t_g: ag_crypto::PointBytes::compressed(&point_from_scalar(&delta)),
        });
        a_points.push(*a_point);
    }

    let batch_base = opening_batch_challenge(sid, u_base, u_rho, x, &openings, &a_points)?;
    let mut alpha_acc = k256::Scalar::ZERO;
    let mut delta_acc = k256::Scalar::ZERO;
    let mut power = k256::Scalar::ONE;
    for (_, _, _, _, alpha) in members {
        alpha_acc = alpha_acc.add(&power.mul(alpha));
        delta_acc = delta_acc.add(&power.mul(&rho.mul(alpha)));
        power = power.mul(&batch_base);
    }

    let t_alpha = sample_scalar(rng);
    let t_delta = sample_scalar(rng);
    let a1 = point_from_scalar(&t_alpha);
    let a2 = *u_base * t_alpha;
    let a3 = *u_rho * t_alpha;
    let a4 = *x * t_alpha;
    let a5 = *u_base * t_delta;
    let a6 = point_from_scalar(&t_delta);
    let first_messages = encode_len_prefixed(&[
        &point_to_compressed(&a1),
        &point_to_compressed(&a2),
        &point_to_compressed(&a3),
        &point_to_compressed(&a4),
        &point_to_compressed(&a5),
        &point_to_compressed(&a6),
        &ScalarBytes::encode(&batch_base).0,
    ]);
    let challenge = hash_scalar(
        b"AG/Rwin/open-hidden-base/cut-and-choose/batch",
        &encode_len_prefixed(&[
            sid,
            &point_to_compressed(u_base),
            &point_to_compressed(u_rho),
            &point_to_compressed(x),
            &first_messages,
            &encode_u32(members.len() as u32),
        ]),
    );
    let z_alpha = t_alpha.add(&challenge.mul(&alpha_acc));
    let z_delta = t_delta.add(&challenge.mul(&delta_acc));
    Ok((
        openings,
        OpeningHiddenBaseBatchProof {
            a1: ag_crypto::PointBytes::compressed(&a1),
            a2: ag_crypto::PointBytes::compressed(&a2),
            a3: ag_crypto::PointBytes::compressed(&a3),
            a4: ag_crypto::PointBytes::compressed(&a4),
            a5: ag_crypto::PointBytes::compressed(&a5),
            a6: ag_crypto::PointBytes::compressed(&a6),
            z_alpha: ScalarBytes::encode(&z_alpha),
            z_delta: ScalarBytes::encode(&z_delta),
        },
    ))
}

pub fn verify_opening_hidden_base_batched(
    sid: &SessionId,
    u_base: &k256::ProjectivePoint,
    u_rho: &k256::ProjectivePoint,
    x: &k256::ProjectivePoint,
    commitments: &[RWinCommitment],
    openings: &[RWinOpenedBatched],
    proof: &OpeningHiddenBaseBatchProof,
) -> Result<bool, ProofError> {
    if openings.is_empty() {
        return Ok(false);
    }

    let (members, batch_base) =
        decode_opening_batch_members(sid, u_base, u_rho, x, commitments, openings)?;

    let a1 = proof.a1.decode()?;
    let a2 = proof.a2.decode()?;
    let a3 = proof.a3.decode()?;
    let a4 = proof.a4.decode()?;
    let a5 = proof.a5.decode()?;
    let a6 = proof.a6.decode()?;
    let z_alpha = proof.z_alpha.decode()?;
    let z_delta = proof.z_delta.decode()?;
    let first_messages = encode_len_prefixed(&[
        &proof.a1.0,
        &proof.a2.0,
        &proof.a3.0,
        &proof.a4.0,
        &proof.a5.0,
        &proof.a6.0,
        &ScalarBytes::encode(&batch_base).0,
    ]);
    let challenge = hash_scalar(
        b"AG/Rwin/open-hidden-base/cut-and-choose/batch",
        &encode_len_prefixed(&[
            sid,
            &point_to_compressed(u_base),
            &point_to_compressed(u_rho),
            &point_to_compressed(x),
            &first_messages,
            &encode_u32(openings.len() as u32),
        ]),
    );

    let mut weights = Vec::with_capacity(members.len());
    let mut power = k256::Scalar::ONE;
    for _ in &members {
        weights.push(challenge.mul(&power));
        power = power.mul(&batch_base);
    }

    let equation_base = hash_scalar_nonzero(
        b"AG/Rwin/open-hidden-base/cut-and-choose/batch-equations",
        &encode_len_prefixed(&[
            sid,
            &point_to_compressed(u_base),
            &point_to_compressed(u_rho),
            &point_to_compressed(x),
            &first_messages,
            &ScalarBytes::encode(&challenge).0,
            &proof.z_alpha.0,
            &proof.z_delta.0,
        ]),
    );
    let mut equation_coefficients = [k256::Scalar::ONE; 6];
    for index in 1..equation_coefficients.len() {
        equation_coefficients[index] = equation_coefficients[index - 1].mul(&equation_base);
    }
    let [q1, q2, q3, q4, q5, q6] = equation_coefficients;

    let mut terms = Vec::with_capacity(10 + members.len() * 5);
    terms.push((
        k256::ProjectivePoint::GENERATOR,
        q1.mul(&z_alpha).add(&q6.mul(&z_delta)),
    ));
    terms.push((*u_base, q2.mul(&z_alpha).add(&q5.mul(&z_delta))));
    terms.push((*u_rho, q3.mul(&z_alpha)));
    terms.push((*x, q4.mul(&z_alpha)));
    terms.extend([
        (a1, -q1),
        (a2, -q2),
        (a3, -q3),
        (a4, -q4),
        (a5, -q5),
        (a6, -q6),
    ]);
    for (member, weight) in members.iter().zip(weights.iter()) {
        terms.push((member.a, -q1.mul(weight)));
        terms.push((member.u_alpha, -q2.mul(weight)));
        terms.push((member.t_u, -q3.add(&q5).mul(weight)));
        terms.push((member.t + member.t_g, -q4.mul(weight)));
        terms.push((member.t_g, -q6.mul(weight)));
    }

    Ok(msm(&terms) == k256::ProjectivePoint::IDENTITY)
}
