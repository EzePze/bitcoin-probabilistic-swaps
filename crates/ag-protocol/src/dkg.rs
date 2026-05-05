use ag_crypto::{
    PointBytes, PreSignature, SessionId, aggregate_public_key, build_presign_session,
    point_from_scalar, point_to_compressed, presign_aggregate, presign_partial,
};
use rand_core::CryptoRngCore;

use crate::{
    DkgCommit, DkgShare, PROTOCOL_VERSION, ProofError, ProtocolError, prove_dlog, verify_dlog,
};

pub fn create_dkg_commit(sid: &SessionId, public_share: &k256::ProjectivePoint) -> DkgCommit {
    DkgCommit {
        version: PROTOCOL_VERSION,
        sid: *sid,
        commit_hash: dkg_commit_hash(public_share),
    }
}

fn dkg_commit_hash(public_share: &k256::ProjectivePoint) -> [u8; 32] {
    ag_crypto::tagged_hash(b"AG/DKG/commit", &point_to_compressed(public_share))
}

pub fn create_dkg_share(
    sid: &SessionId,
    public_share: &k256::ProjectivePoint,
    secret_share: &k256::Scalar,
    domain: &[u8],
    rng: &mut impl CryptoRngCore,
) -> DkgShare {
    DkgShare {
        version: PROTOCOL_VERSION,
        sid: *sid,
        pubkey: PointBytes::compressed(public_share),
        pi_dlog: prove_dlog(sid, domain, public_share, secret_share, rng),
    }
}

pub fn verify_dkg_share(
    sid: &SessionId,
    commit: &DkgCommit,
    share: &DkgShare,
    domain: &[u8],
) -> Result<k256::ProjectivePoint, ProtocolError> {
    if commit.version != PROTOCOL_VERSION
        || share.version != PROTOCOL_VERSION
        || commit.sid != *sid
        || share.sid != *sid
    {
        return Err(ProtocolError::InvalidParameters);
    }
    let point = share.pubkey.decode()?;
    if commit.commit_hash != dkg_commit_hash(&point) {
        return Err(ProtocolError::Proof(ProofError::VerificationFailed));
    }
    if !verify_dlog(sid, domain, &point, &share.pi_dlog)? {
        return Err(ProtocolError::Proof(ProofError::VerificationFailed));
    }
    Ok(point)
}

pub fn presign_for_transaction(
    aggregate_key: &k256::ProjectivePoint,
    dealer_key_share: &k256::Scalar,
    party_key_share: &k256::Scalar,
    dealer_nonce: &k256::Scalar,
    party_nonce: &k256::Scalar,
    statement: &k256::ProjectivePoint,
    message: &[u8; 32],
) -> Result<PresignRound, ProtocolError> {
    let aggregate_nonce = point_from_scalar(dealer_nonce) + point_from_scalar(party_nonce);
    let session = build_presign_session(*aggregate_key, aggregate_nonce, *statement, message)?;
    let partial_dealer = presign_partial(&session, dealer_key_share, dealer_nonce);
    let partial_party = presign_partial(&session, party_key_share, party_nonce);
    let presig = presign_aggregate(&session, &[partial_dealer, partial_party])?;
    Ok(PresignRound {
        dealer_partial: partial_dealer,
        party_partial: partial_party,
        presig,
    })
}

#[derive(Clone, Debug)]
pub struct PresignRound {
    pub dealer_partial: k256::Scalar,
    pub party_partial: k256::Scalar,
    pub presig: PreSignature,
}

pub fn aggregate_tmp_key(
    dealer_share: &k256::Scalar,
    party_share: &k256::Scalar,
) -> Result<k256::ProjectivePoint, ProtocolError> {
    Ok(aggregate_public_key(&[
        point_from_scalar(dealer_share),
        point_from_scalar(party_share),
    ])?)
}
