use core::fmt;

mod groth_det_hg;

use k256::{
    AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint, Scalar, Secp256k1,
    elliptic_curve::{
        bigint::U256,
        ff::{Field, PrimeField},
        group::{Group, prime::PrimeCurveAffine},
        hash2curve::{ExpandMsgXmd, GroupDigest},
        ops::{Reduce, ReduceNonZero},
        sec1::{FromEncodedPoint, ToEncodedPoint},
    },
};
use rand_core::CryptoRngCore;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error as DeError, SeqAccess, Visitor},
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use groth_det_hg::{
    GROTH_DET_TWEAK_BOUND, GrothDetTraceV1, HgScheme, MAX_GROTH_DET_ELL, guess_be32_from_bits,
    hg_groth_det_trace_v1, hg_groth_det_v1, hg_with_scheme, hg_with_scheme_from_bits,
    mask_guess_be32,
};

pub type SessionId = [u8; 32];

const NUMS_XONLY: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

const HG_DST: &[u8] = b"AG-HG-V2-secp256k1_XMD:SHA-256_SSWU_RO_";
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid scalar encoding")]
    InvalidScalar,
    #[error("invalid point encoding")]
    InvalidPoint,
    #[error("invalid ell parameter")]
    InvalidEll,
    #[error("invalid input length")]
    InvalidInputLength,
    #[error("point at infinity is not allowed here")]
    PointAtInfinity,
    #[error("scalar inversion failed")]
    ScalarInversion,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("statement does not match witness")]
    StatementMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PointBytes(pub [u8; 33]);

impl Serialize for PointBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for PointBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_fixed_33(deserializer).map(Self)
    }
}

impl PointBytes {
    pub fn compressed(point: &ProjectivePoint) -> Self {
        Self(point_to_compressed(point))
    }

    pub fn decode(&self) -> Result<ProjectivePoint, CryptoError> {
        point_from_sec1_bytes(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScalarBytes(pub [u8; 32]);

impl ScalarBytes {
    pub fn encode(scalar: &Scalar) -> Self {
        Self(scalar.to_bytes().into())
    }

    pub fn decode(&self) -> Result<Scalar, CryptoError> {
        let scalar = Scalar::from_repr(FieldBytes::from(self.0));
        Option::<Scalar>::from(scalar).ok_or(CryptoError::InvalidScalar)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElGamalCiphertext {
    pub c1: PointBytes,
    pub c2: PointBytes,
}

fn deserialize_fixed_33<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 33], D::Error> {
    struct Fixed33Visitor;

    impl<'de> Visitor<'de> for Fixed33Visitor {
        type Value = [u8; 33];

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a 33-byte compressed curve point")
        }

        fn visit_bytes<E: DeError>(self, value: &[u8]) -> Result<Self::Value, E> {
            fixed_33_from_slice(value).map_err(|_| E::invalid_length(value.len(), &self))
        }

        fn visit_byte_buf<E: DeError>(self, value: Vec<u8>) -> Result<Self::Value, E> {
            self.visit_bytes(&value)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut bytes = [0u8; 33];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = seq
                    .next_element()?
                    .ok_or_else(|| DeError::invalid_length(index, &self))?;
            }
            if seq.next_element::<u8>()?.is_some() {
                return Err(DeError::invalid_length(34, &self));
            }
            Ok(bytes)
        }
    }

    deserializer.deserialize_any(Fixed33Visitor)
}

fn fixed_33_from_slice(value: &[u8]) -> Result<[u8; 33], CryptoError> {
    let bytes: [u8; 33] = value
        .try_into()
        .map_err(|_| CryptoError::InvalidInputLength)?;
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OprfClientState {
    #[zeroize(skip)]
    pub input_bits: Vec<u8>,
    pub blind: [u8; 32],
}

impl OprfClientState {
    pub fn blind_scalar(&self) -> Result<Scalar, CryptoError> {
        scalar_from_bytes(self.blind)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreSignature {
    pub nonce_xonly: [u8; 32],
    pub presig_s: ScalarBytes,
    pub adaptor_sign: i8,
}

#[derive(Clone, Debug)]
pub struct PresignSession {
    pub aggregate_key_full: ProjectivePoint,
    pub aggregate_key_xonly: [u8; 32],
    pub aggregate_nonce: ProjectivePoint,
    pub statement: ProjectivePoint,
    pub effective_nonce: ProjectivePoint,
    pub challenge: Scalar,
    pub key_sign: Scalar,
    pub adaptor_sign: Scalar,
}

pub fn encode_u32(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

pub fn encode_len_prefixed(parts: &[&[u8]]) -> Vec<u8> {
    let total = parts.iter().map(|part| 4 + part.len()).sum();
    let mut out = Vec::with_capacity(total);
    for part in parts {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

pub fn fixed_width_bits(value: u32, ell: u8) -> Vec<u8> {
    let width = (ell as usize).div_ceil(8);
    let raw = value.to_be_bytes();
    let mut out = vec![0u8; width];
    let copy_len = raw.len().min(width);
    out[width - copy_len..].copy_from_slice(&raw[raw.len() - copy_len..]);
    if !ell.is_multiple_of(8) {
        let used = ell % 8;
        let mask = (1u8 << used) - 1;
        out[0] &= mask;
    }
    out
}

pub fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(data);
    hasher.finalize().into()
}

pub fn hash_scalar(tag: &[u8], data: &[u8]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(tagged_hash(tag, data)))
}

pub fn hash_scalar_nonzero(tag: &[u8], data: &[u8]) -> Scalar {
    <Scalar as ReduceNonZero<U256>>::reduce_nonzero_bytes(&FieldBytes::from(tagged_hash(tag, data)))
}

pub fn scalar_from_bytes(bytes: [u8; 32]) -> Result<Scalar, CryptoError> {
    let scalar = Scalar::from_repr(FieldBytes::from(bytes));
    Option::<Scalar>::from(scalar).ok_or(CryptoError::InvalidScalar)
}

pub fn sample_scalar(rng: &mut impl CryptoRngCore) -> Scalar {
    loop {
        let scalar = Scalar::random(&mut *rng);
        if !bool::from(scalar.is_zero()) {
            return scalar;
        }
    }
}

pub fn scalar_to_bytes(scalar: &Scalar) -> [u8; 32] {
    scalar.to_bytes().into()
}

pub fn derive_session_oprf_secret(master: &Scalar, sid: &SessionId) -> Scalar {
    hash_scalar_nonzero(
        b"AG/OPRF/session-sk",
        &encode_len_prefixed(&[&scalar_to_bytes(master), sid]),
    )
}

pub fn point_from_scalar(scalar: &Scalar) -> ProjectivePoint {
    ProjectivePoint::GENERATOR * scalar
}

pub fn point_from_sec1_bytes(bytes: &[u8]) -> Result<ProjectivePoint, CryptoError> {
    let encoded = EncodedPoint::from_bytes(bytes).map_err(|_| CryptoError::InvalidPoint)?;
    let affine = AffinePoint::from_encoded_point(&encoded);
    let affine = Option::<AffinePoint>::from(affine).ok_or(CryptoError::InvalidPoint)?;
    if bool::from(affine.is_identity()) {
        return Err(CryptoError::PointAtInfinity);
    }
    Ok(ProjectivePoint::from(affine))
}

pub fn point_to_compressed(point: &ProjectivePoint) -> [u8; 33] {
    let encoded = point.to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(encoded.as_bytes());
    out
}

pub fn point_to_xonly(point: &ProjectivePoint) -> [u8; 32] {
    let encoded = point.to_encoded_point(true);
    let mut out = [0u8; 32];
    out.copy_from_slice(&encoded.as_bytes()[1..33]);
    out
}

pub fn point_has_even_y(point: &ProjectivePoint) -> bool {
    let encoded = point.to_encoded_point(true);
    encoded.as_bytes()[0] == 0x02
}

pub fn lift_x_even(xonly: [u8; 32]) -> Result<ProjectivePoint, CryptoError> {
    let mut sec1 = [0u8; 33];
    sec1[0] = 0x02;
    sec1[1..].copy_from_slice(&xonly);
    point_from_sec1_bytes(&sec1)
}

pub fn evenized_point(point: &ProjectivePoint) -> (ProjectivePoint, Scalar) {
    if point_has_even_y(point) {
        (*point, Scalar::ONE)
    } else {
        (-*point, Scalar::ONE.negate())
    }
}

pub fn nums_internal_point(sid: &SessionId) -> ProjectivePoint {
    let base = lift_x_even(NUMS_XONLY).expect("valid BIP341 NUMS point");
    let tweak = hash_scalar(b"AG/internal-key", sid);
    base + point_from_scalar(&tweak)
}

pub fn hg(bits: &[u8]) -> ProjectivePoint {
    hash_to_curve_with_dst(HG_DST, &[bits])
}

pub fn hash_to_curve_with_dst(dst: &[u8], parts: &[&[u8]]) -> ProjectivePoint {
    let msg = encode_len_prefixed(parts);
    Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(&[msg.as_slice()], &[dst])
        .expect("fixed-length hash_to_curve inputs should not fail")
}

pub fn point_hash_scalar(input_bits: &[u8], point: &ProjectivePoint) -> Scalar {
    hash_scalar_nonzero(
        b"AG/H_p_oprf",
        &encode_len_prefixed(&[input_bits, &point_to_compressed(point)]),
    )
}

pub fn oprf_req_from_point(
    input_bits: &[u8],
    point: &ProjectivePoint,
    rng: &mut impl CryptoRngCore,
) -> (OprfClientState, ProjectivePoint) {
    let blind = sample_scalar(rng);
    let req = *point * blind;
    (
        OprfClientState {
            input_bits: input_bits.to_vec(),
            blind: scalar_to_bytes(&blind),
        },
        req,
    )
}

pub fn oprf_output_point_from_hg(secret: &Scalar, hg_point: &ProjectivePoint) -> ProjectivePoint {
    *hg_point * secret
}

pub fn oprf_eval_from_point(
    secret: &Scalar,
    input_bits: &[u8],
    hg_point: &ProjectivePoint,
) -> Scalar {
    let point = oprf_output_point_from_hg(secret, hg_point);
    point_hash_scalar(input_bits, &point)
}

pub fn oprf_finalize_from_point(
    state: &OprfClientState,
    response: &ProjectivePoint,
) -> Result<Scalar, CryptoError> {
    let point = oprf_finalize_point(state, response)?;
    Ok(point_hash_scalar(&state.input_bits, &point))
}

pub fn h_point(point: &ProjectivePoint) -> Scalar {
    hash_scalar_nonzero(
        b"AG/H_point",
        &encode_len_prefixed(&[&point_to_compressed(point)]),
    )
}

pub fn oprf_req(
    input_bits: &[u8],
    rng: &mut impl CryptoRngCore,
) -> (OprfClientState, ProjectivePoint) {
    oprf_req_from_point(input_bits, &hg(input_bits), rng)
}

pub fn oprf_blind_eval(secret: &Scalar, request: &ProjectivePoint) -> ProjectivePoint {
    request * secret
}

pub fn oprf_output_point(secret: &Scalar, input_bits: &[u8]) -> ProjectivePoint {
    oprf_output_point_from_hg(secret, &hg(input_bits))
}

pub fn oprf_finalize_point(
    state: &OprfClientState,
    response: &ProjectivePoint,
) -> Result<ProjectivePoint, CryptoError> {
    let blind = state.blind_scalar()?;
    let inv = Option::<Scalar>::from(blind.invert()).ok_or(CryptoError::ScalarInversion)?;
    Ok(*response * inv)
}

pub fn oprf_finalize(
    state: &OprfClientState,
    response: &ProjectivePoint,
) -> Result<Scalar, CryptoError> {
    oprf_finalize_from_point(state, response)
}

pub fn oprf_eval(secret: &Scalar, input_bits: &[u8]) -> Scalar {
    oprf_eval_from_point(secret, input_bits, &hg(input_bits))
}

pub fn elgamal_keygen(rng: &mut impl CryptoRngCore) -> (ProjectivePoint, Scalar) {
    let secret = sample_scalar(rng);
    (point_from_scalar(&secret), secret)
}

pub fn elgamal_encrypt(
    public: &ProjectivePoint,
    message: &ProjectivePoint,
    rng: &mut impl CryptoRngCore,
) -> (ElGamalCiphertext, Scalar) {
    let alpha = sample_scalar(rng);
    let c1 = point_from_scalar(&alpha);
    let c2 = *message + (*public * alpha);
    (
        ElGamalCiphertext {
            c1: PointBytes::compressed(&c1),
            c2: PointBytes::compressed(&c2),
        },
        alpha,
    )
}

pub fn elgamal_decrypt(
    secret: &Scalar,
    ciphertext: &ElGamalCiphertext,
) -> Result<ProjectivePoint, CryptoError> {
    let c1 = ciphertext.c1.decode()?;
    let c2 = ciphertext.c2.decode()?;
    Ok(c2 - (c1 * secret))
}

pub fn bip340_challenge(
    nonce_xonly: &[u8; 32],
    pubkey_xonly: &[u8; 32],
    message: &[u8; 32],
) -> Scalar {
    let hash = tagged_hash(
        b"BIP0340/challenge",
        &[nonce_xonly.as_slice(), pubkey_xonly, message].concat(),
    );
    <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(hash))
}

pub fn aggregate_public_key(shares: &[ProjectivePoint]) -> Result<ProjectivePoint, CryptoError> {
    let point = shares
        .iter()
        .copied()
        .fold(ProjectivePoint::IDENTITY, |acc, point| acc + point);
    if bool::from(point.is_identity()) {
        return Err(CryptoError::PointAtInfinity);
    }
    Ok(point)
}

pub fn build_presign_session(
    aggregate_key_full: ProjectivePoint,
    aggregate_nonce: ProjectivePoint,
    statement: ProjectivePoint,
    message: &[u8; 32],
) -> Result<PresignSession, CryptoError> {
    let (effective_key, key_sign) = evenized_point(&aggregate_key_full);
    let aggregate_key_xonly = point_to_xonly(&effective_key);
    let (effective_nonce, adaptor_sign) = evenized_point(&(aggregate_nonce + statement));
    let challenge = bip340_challenge(
        &point_to_xonly(&effective_nonce),
        &aggregate_key_xonly,
        message,
    );
    Ok(PresignSession {
        aggregate_key_full,
        aggregate_key_xonly,
        aggregate_nonce,
        statement,
        effective_nonce,
        challenge,
        key_sign,
        adaptor_sign,
    })
}

pub fn presign_partial(
    session: &PresignSession,
    secret_share: &Scalar,
    nonce_share: &Scalar,
) -> Scalar {
    let key_term = session.key_sign.mul(secret_share).mul(&session.challenge);
    let nonce_term = session.adaptor_sign.mul(nonce_share);
    key_term.add(&nonce_term)
}

pub fn presign_aggregate(
    session: &PresignSession,
    partials: &[Scalar],
) -> Result<PreSignature, CryptoError> {
    if partials.is_empty() {
        return Err(CryptoError::InvalidScalar);
    }

    let s_hat = partials
        .iter()
        .fold(Scalar::ZERO, |acc, part| acc.add(part));
    Ok(PreSignature {
        nonce_xonly: point_to_xonly(&session.effective_nonce),
        presig_s: ScalarBytes::encode(&s_hat),
        adaptor_sign: if session.adaptor_sign == Scalar::ONE {
            1
        } else {
            -1
        },
    })
}

pub fn presig_preverify(
    statement: &ProjectivePoint,
    presig: &PreSignature,
    aggregate_key_xonly: &[u8; 32],
    message: &[u8; 32],
) -> Result<bool, CryptoError> {
    let s_hat = presig.presig_s.decode()?;
    let effective_nonce = lift_x_even(presig.nonce_xonly)?;
    let even_key = lift_x_even(*aggregate_key_xonly)?;
    let challenge = bip340_challenge(&presig.nonce_xonly, aggregate_key_xonly, message);
    let adaptor_sign = if presig.adaptor_sign >= 0 {
        Scalar::ONE
    } else {
        Scalar::ONE.negate()
    };
    let expected = effective_nonce + (even_key * challenge) - (*statement * adaptor_sign);
    Ok(point_from_scalar(&s_hat) == expected)
}

pub fn adapt_signature(
    statement: &ProjectivePoint,
    witness: &Scalar,
    presig: &PreSignature,
    aggregate_key_xonly: &[u8; 32],
    message: &[u8; 32],
) -> Result<[u8; 64], CryptoError> {
    if point_from_scalar(witness) != *statement {
        return Err(CryptoError::StatementMismatch);
    }
    if !presig_preverify(statement, presig, aggregate_key_xonly, message)? {
        return Err(CryptoError::InvalidSignature);
    }

    let adaptor_sign = if presig.adaptor_sign >= 0 {
        Scalar::ONE
    } else {
        Scalar::ONE.negate()
    };
    let s_hat = presig.presig_s.decode()?;
    let final_s = s_hat.add(&adaptor_sign.mul(witness));

    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&presig.nonce_xonly);
    out[32..].copy_from_slice(&scalar_to_bytes(&final_s));
    verify_bip340_signature(aggregate_key_xonly, message, &out)?;
    Ok(out)
}

pub fn extract_adaptor_secret_unchecked(
    statement: &ProjectivePoint,
    presig: &PreSignature,
    final_signature: &[u8; 64],
) -> Result<Scalar, CryptoError> {
    let mut final_s_bytes = [0u8; 32];
    final_s_bytes.copy_from_slice(&final_signature[32..]);
    let final_s = scalar_from_bytes(final_s_bytes)?;
    let s_hat = presig.presig_s.decode()?;
    let delta = final_s.sub(&s_hat);
    let witness = if presig.adaptor_sign >= 0 {
        delta
    } else {
        delta.negate()
    };
    if point_from_scalar(&witness) != *statement {
        return Err(CryptoError::StatementMismatch);
    }
    Ok(witness)
}

pub fn extract_adaptor_secret_checked(
    statement: &ProjectivePoint,
    presig: &PreSignature,
    final_signature: &[u8; 64],
    aggregate_key_xonly: &[u8; 32],
    message: &[u8; 32],
) -> Result<Scalar, CryptoError> {
    verify_bip340_signature(aggregate_key_xonly, message, final_signature)?;
    extract_adaptor_secret_unchecked(statement, presig, final_signature)
}

pub fn verify_bip340_signature(
    aggregate_key_xonly: &[u8; 32],
    message: &[u8; 32],
    signature_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let mut nonce_xonly = [0u8; 32];
    nonce_xonly.copy_from_slice(&signature_bytes[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature_bytes[32..]);
    let s = scalar_from_bytes(s_bytes)?;
    let nonce = lift_x_even(nonce_xonly)?;
    let public_key = lift_x_even(*aggregate_key_xonly)?;
    let challenge = bip340_challenge(&nonce_xonly, aggregate_key_xonly, message);
    if point_from_scalar(&s) == nonce + (public_key * challenge) {
        Ok(())
    } else {
        Err(CryptoError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn hg_is_deterministic() {
        let a = hg(&[0x01, 0x02]);
        let b = hg(&[0x01, 0x02]);
        assert_eq!(point_to_compressed(&a), point_to_compressed(&b));
    }

    #[test]
    fn hg_is_not_public_generator_scalar_map() {
        let bits = [0x01, 0x02];
        let scalar_map = point_from_scalar(&hash_scalar_nonzero(
            b"AG/HG",
            &encode_len_prefixed(&[&bits]),
        ));
        let current = hg(&bits);
        assert_ne!(
            point_to_compressed(&scalar_map),
            point_to_compressed(&current)
        );
    }

    #[test]
    fn oprf_point_output_is_not_publicly_derived_from_pk_via_scalar_map() {
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let pk = point_from_scalar(&sk);
        let input = [0x42, 0x99];
        let scalar_map = hash_scalar_nonzero(b"AG/HG", &encode_len_prefixed(&[&input]));
        let publicly_derived = pk * scalar_map;
        let actual = oprf_output_point(&sk, &input);
        assert_ne!(
            point_to_compressed(&publicly_derived),
            point_to_compressed(&actual)
        );
    }

    #[test]
    fn oprf_roundtrip_matches_eval() {
        let mut rng = OsRng;
        let sk = sample_scalar(&mut rng);
        let input = [0x0b, 0xcd];
        let (st, req) = oprf_req(&input, &mut rng);
        let res = oprf_blind_eval(&sk, &req);
        let finalised = oprf_finalize(&st, &res).unwrap();
        let direct = oprf_eval(&sk, &input);
        assert_eq!(finalised, direct);
    }

    #[test]
    fn elgamal_roundtrip() {
        let mut rng = OsRng;
        let (public, secret) = elgamal_keygen(&mut rng);
        let msg = hg(&[0xde, 0xad, 0xbe, 0xef]);
        let (ct, _) = elgamal_encrypt(&public, &msg, &mut rng);
        let recovered = elgamal_decrypt(&secret, &ct).unwrap();
        assert_eq!(point_to_compressed(&recovered), point_to_compressed(&msg));
    }

    #[test]
    fn adaptor_flow_roundtrip() {
        let mut rng = OsRng;
        let x0 = sample_scalar(&mut rng);
        let x1 = sample_scalar(&mut rng);
        let r0 = sample_scalar(&mut rng);
        let r1 = sample_scalar(&mut rng);
        let witness = sample_scalar(&mut rng);
        let message = tagged_hash(b"test-msg", b"altruistic-gambling");

        let aggregate_key =
            aggregate_public_key(&[point_from_scalar(&x0), point_from_scalar(&x1)]).unwrap();
        let aggregate_nonce = point_from_scalar(&r0) + point_from_scalar(&r1);
        let statement = point_from_scalar(&witness);
        let session =
            build_presign_session(aggregate_key, aggregate_nonce, statement, &message).unwrap();
        let p0 = presign_partial(&session, &x0, &r0);
        let p1 = presign_partial(&session, &x1, &r1);
        let presig = presign_aggregate(&session, &[p0, p1]).unwrap();

        assert!(
            presig_preverify(&statement, &presig, &session.aggregate_key_xonly, &message).unwrap()
        );

        let signature = adapt_signature(
            &statement,
            &witness,
            &presig,
            &session.aggregate_key_xonly,
            &message,
        )
        .unwrap();
        let extracted = extract_adaptor_secret_unchecked(&statement, &presig, &signature).unwrap();
        assert_eq!(extracted, witness);
    }

    #[test]
    fn compressed_point_wrappers_use_fixed_width_encoding() {
        let mut rng = OsRng;

        let point = point_from_scalar(&sample_scalar(&mut rng));
        let point_bytes = PointBytes::compressed(&point);
        assert_eq!(point_bytes.0.len(), 33);
        assert_eq!(point_bytes.decode().unwrap(), point);
    }
}
