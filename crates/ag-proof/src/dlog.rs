use ag_crypto::{
    PointBytes, ScalarBytes, SessionId, point_from_scalar, point_to_compressed, sample_scalar,
};
use merlin::Transcript;

use crate::{DLogProof, ProofError, fs::merlin_challenge_scalar};

fn dlog_transcript(
    sid: &SessionId,
    domain: &[u8],
    public_key: &k256::ProjectivePoint,
    commitment: &k256::ProjectivePoint,
) -> Transcript {
    let mut transcript = Transcript::new(b"AG/RDL");
    transcript.append_message(b"domain", domain);
    transcript.append_message(b"sid", sid);
    transcript.append_message(b"pk", &point_to_compressed(public_key));
    transcript.append_message(b"commitment", &point_to_compressed(commitment));
    transcript
}

pub fn prove_dlog(
    sid: &SessionId,
    domain: &[u8],
    public_key: &k256::ProjectivePoint,
    secret: &k256::Scalar,
    rng: &mut impl rand_core::CryptoRngCore,
) -> DLogProof {
    let nonce = sample_scalar(rng);
    let commitment = point_from_scalar(&nonce);
    let mut transcript = dlog_transcript(sid, domain, public_key, &commitment);
    let challenge = merlin_challenge_scalar(&mut transcript, b"challenge", b"AG/RDL/fs");
    let response = nonce.add(&challenge.mul(secret));
    DLogProof {
        commitment: PointBytes::compressed(&commitment),
        response: ScalarBytes::encode(&response),
    }
}

pub fn verify_dlog(
    sid: &SessionId,
    domain: &[u8],
    public_key: &k256::ProjectivePoint,
    proof: &DLogProof,
) -> Result<bool, ProofError> {
    let commitment = proof.commitment.decode()?;
    let response = proof.response.decode()?;
    let mut transcript = dlog_transcript(sid, domain, public_key, &commitment);
    let challenge = merlin_challenge_scalar(&mut transcript, b"challenge", b"AG/RDL/fs");
    Ok(point_from_scalar(&response) == commitment + (*public_key * challenge))
}
