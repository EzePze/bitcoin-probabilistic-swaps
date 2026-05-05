use ag_crypto::hash_scalar;
use merlin::Transcript;

pub(crate) fn merlin_challenge_scalar(
    transcript: &mut Transcript,
    label: &'static [u8],
    domain: &'static [u8],
) -> k256::Scalar {
    let mut bytes = [0u8; 64];
    transcript.challenge_bytes(label, &mut bytes);
    hash_scalar(domain, &bytes)
}
