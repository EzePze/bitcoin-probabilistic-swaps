use ag_crypto::{
    ElGamalCiphertext, PointBytes, ScalarBytes, SessionId, point_from_scalar, point_to_compressed,
    sample_scalar,
};
use merlin::Transcript;

use crate::{PointREncProof, ProofError, REncProof, fs::merlin_challenge_scalar};

pub struct REncStatement<'a> {
    pub sid: &'a SessionId,
    pub pk_d: &'a k256::ProjectivePoint,
    pub z_point: &'a k256::ProjectivePoint,
    pub req: &'a k256::ProjectivePoint,
    pub ct: &'a ElGamalCiphertext,
}

pub struct REncWitness<'a> {
    pub sk_d: &'a k256::Scalar,
    pub alpha: &'a k256::Scalar,
}

fn renc_transcript(
    statement: &REncStatement<'_>,
    r1: &k256::ProjectivePoint,
    r2: &k256::ProjectivePoint,
    r3: &k256::ProjectivePoint,
) -> Transcript {
    let mut transcript = Transcript::new(b"AG/REnc");
    transcript.append_message(b"sid", statement.sid);
    transcript.append_message(b"pk_d", &point_to_compressed(statement.pk_d));
    transcript.append_message(b"z_point", &point_to_compressed(statement.z_point));
    transcript.append_message(b"req", &point_to_compressed(statement.req));
    transcript.append_message(b"c1", &statement.ct.c1.0);
    transcript.append_message(b"c2", &statement.ct.c2.0);
    transcript.append_message(b"r1", &point_to_compressed(r1));
    transcript.append_message(b"r2", &point_to_compressed(r2));
    transcript.append_message(b"r3", &point_to_compressed(r3));
    transcript
}

pub fn prove_renc(
    statement: &REncStatement<'_>,
    witness: &REncWitness<'_>,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<REncProof, ProofError> {
    let r_sk = sample_scalar(rng);
    let r_alpha = sample_scalar(rng);
    let r1 = point_from_scalar(&r_sk);
    let r2 = point_from_scalar(&r_alpha);
    let r3 = (*statement.z_point * r_alpha) + (*statement.req * r_sk);
    let mut transcript = renc_transcript(statement, &r1, &r2, &r3);
    let challenge = merlin_challenge_scalar(&mut transcript, b"challenge", b"AG/REnc/fs");
    let z_sk = r_sk.add(&challenge.mul(witness.sk_d));
    let z_alpha = r_alpha.add(&challenge.mul(witness.alpha));
    Ok(REncProof::PointElGamal(PointREncProof {
        r1: PointBytes::compressed(&r1),
        r2: PointBytes::compressed(&r2),
        r3: PointBytes::compressed(&r3),
        z_sk: ScalarBytes::encode(&z_sk),
        z_alpha: ScalarBytes::encode(&z_alpha),
    }))
}

pub fn verify_renc(statement: &REncStatement<'_>, proof: &REncProof) -> Result<bool, ProofError> {
    let REncProof::PointElGamal(proof) = proof;
    let r1 = proof.r1.decode()?;
    let r2 = proof.r2.decode()?;
    let r3 = proof.r3.decode()?;
    let z_sk = proof.z_sk.decode()?;
    let z_alpha = proof.z_alpha.decode()?;
    let c1 = statement.ct.c1.decode()?;
    let c2 = statement.ct.c2.decode()?;
    let mut transcript = renc_transcript(statement, &r1, &r2, &r3);
    let challenge = merlin_challenge_scalar(&mut transcript, b"challenge", b"AG/REnc/fs");
    Ok(
        point_from_scalar(&z_sk) == r1 + (*statement.pk_d * challenge)
            && point_from_scalar(&z_alpha) == r2 + (c1 * challenge)
            && ((*statement.z_point * z_alpha) + (*statement.req * z_sk)) == r3 + (c2 * challenge),
    )
}
