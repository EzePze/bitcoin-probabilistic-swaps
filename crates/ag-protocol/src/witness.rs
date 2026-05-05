use ag_crypto::{OprfClientState, SessionId};
use ag_rwin_core::{groth_det_oprf_eval, groth_det_oprf_finalize, groth_det_req};
use rand_core::CryptoRngCore;

use crate::ProtocolError;

pub fn eval_rwin_witness(
    sid: &SessionId,
    sk_d_oprf: &k256::Scalar,
    bits: &[u8],
    ell: u8,
) -> Result<k256::Scalar, ProtocolError> {
    Ok(groth_det_oprf_eval(sid, sk_d_oprf, bits, ell as u16)?)
}

pub fn finalize_rwin_witness(
    sid: &SessionId,
    state: &OprfClientState,
    response: &k256::ProjectivePoint,
    ell: u8,
) -> Result<k256::Scalar, ProtocolError> {
    Ok(groth_det_oprf_finalize(sid, state, response, ell as u16)?)
}

pub fn make_rwin_guess_request(
    guess_bits: &[u8],
    ell: u8,
    rng: &mut impl CryptoRngCore,
) -> Result<(OprfClientState, k256::ProjectivePoint), ProtocolError> {
    Ok(groth_det_req(guess_bits, ell as u16, rng)?)
}

#[cfg(test)]
mod tests {
    use ag_crypto::{fixed_width_bits, sample_scalar};
    use rand_core::OsRng;

    use super::*;

    #[test]
    fn groth_det_roundtrip_matches_direct_eval() {
        let mut rng = OsRng;
        let sid = [0x44; 32];
        let sk = sample_scalar(&mut rng);
        let bits = fixed_width_bits(11, 32);
        let (state, req) = make_rwin_guess_request(&bits, 32, &mut rng).unwrap();
        let response = req * sk;
        let finalized = finalize_rwin_witness(&sid, &state, &response, 32).unwrap();
        let direct = eval_rwin_witness(&sid, &sk, &bits, 32).unwrap();
        assert_eq!(finalized, direct);
    }
}
