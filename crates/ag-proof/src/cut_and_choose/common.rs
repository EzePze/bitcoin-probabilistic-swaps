use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, RwLock},
};

use ag_crypto::{
    HgScheme, encode_len_prefixed, encode_u32, fixed_width_bits, hash_to_curve_with_dst,
    hg_with_scheme_from_bits, point_to_compressed,
};
use once_cell::sync::Lazy;

use crate::{
    CUT_AND_CHOOSE_MAX_ELL, CiphertextOrStatement, CutAndChooseChallenge,
    OpeningHiddenBaseStatement, ProofError, RWinCommitment,
};

const CUT_AND_CHOOSE_U_BASE_DST: &[u8] = b"AG-CnC-V4-u-base-secp256k1_XMD:SHA-256_SSWU_RO_";

static CUT_AND_CHOOSE_U_BASE: Lazy<k256::ProjectivePoint> =
    Lazy::new(|| hash_to_curve_with_dst(CUT_AND_CHOOSE_U_BASE_DST, &[b"AG/cut-and-choose/u-base"]));

#[derive(Debug)]
pub(super) struct CandidateTable {
    pub bits: Vec<Vec<u8>>,
    pub points: Vec<k256::ProjectivePoint>,
    pub index_by_bits: HashMap<Vec<u8>, usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum CandidateTableScheme {
    GrothDet,
}

type CandidateCache = RwLock<HashMap<(CandidateTableScheme, u8), Arc<CandidateTable>>>;

static CANDIDATE_CACHE: Lazy<CandidateCache> = Lazy::new(|| RwLock::new(HashMap::new()));

pub(super) fn cut_and_choose_u_base() -> k256::ProjectivePoint {
    *CUT_AND_CHOOSE_U_BASE
}

pub(super) fn candidate_table(ell: u8) -> Result<Arc<CandidateTable>, ProofError> {
    candidate_table_for_scheme(CandidateTableScheme::GrothDet, ell)
}

pub(super) fn candidate_table_for_scheme(
    scheme: CandidateTableScheme,
    ell: u8,
) -> Result<Arc<CandidateTable>, ProofError> {
    if ell == 0 || ell > CUT_AND_CHOOSE_MAX_ELL {
        return Err(ProofError::InvalidParameter);
    }

    if let Some(found) = CANDIDATE_CACHE.read().expect("cache").get(&(scheme, ell)) {
        return Ok(Arc::clone(found));
    }

    let Some(upper) = 1usize.checked_shl(u32::from(ell)) else {
        return Err(ProofError::InvalidParameter);
    };
    if upper > (u32::MAX as usize) {
        return Err(ProofError::InvalidParameter);
    }

    let mut bits = Vec::with_capacity(upper);
    let mut points = Vec::with_capacity(upper);
    let mut index_by_bits = HashMap::with_capacity(upper);
    for value in 0..upper {
        let candidate_bits = fixed_width_bits(value as u32, ell);
        let point = match scheme {
            CandidateTableScheme::GrothDet => hg_with_scheme_from_bits(
                HgScheme::GrothDetSecp256k1T128V1,
                ell as u16,
                &candidate_bits,
            )?,
        };
        index_by_bits.insert(candidate_bits.clone(), value);
        bits.push(candidate_bits);
        points.push(point);
    }

    let generated = Arc::new(CandidateTable {
        bits,
        points,
        index_by_bits,
    });
    CANDIDATE_CACHE
        .write()
        .expect("cache")
        .insert((scheme, ell), Arc::clone(&generated));
    Ok(generated)
}

pub(super) fn ciphertext_or_statement_bytes(statement: &CiphertextOrStatement<'_>) -> Vec<u8> {
    encode_len_prefixed(&[
        &point_to_compressed(statement.u_base),
        &point_to_compressed(statement.pk),
        &point_to_compressed(statement.u_rho),
        &point_to_compressed(statement.v),
        &[statement.ell],
    ])
}

pub(super) fn opening_statement_bytes(statement: &OpeningHiddenBaseStatement<'_>) -> Vec<u8> {
    encode_len_prefixed(&[
        &point_to_compressed(statement.u_base),
        &point_to_compressed(statement.u_rho),
        &point_to_compressed(statement.x),
        &point_to_compressed(statement.a),
        &point_to_compressed(statement.y),
        &point_to_compressed(statement.u_alpha),
        &point_to_compressed(statement.t_u),
        &point_to_compressed(statement.t_g),
    ])
}

pub(super) fn opening_batch_member_bytes(
    index: u32,
    a: &k256::ProjectivePoint,
    t: &k256::ProjectivePoint,
    u_alpha: &k256::ProjectivePoint,
    t_u: &k256::ProjectivePoint,
    t_g: &k256::ProjectivePoint,
) -> Vec<u8> {
    encode_len_prefixed(&[
        &encode_u32(index),
        &point_to_compressed(a),
        &point_to_compressed(t),
        &point_to_compressed(u_alpha),
        &point_to_compressed(t_u),
        &point_to_compressed(t_g),
    ])
}

fn sample_bounded_index(upper: usize, rng: &mut impl rand_core::RngCore) -> usize {
    debug_assert!(upper > 0);
    let upper = upper as u64;
    let zone = u64::MAX - (u64::MAX % upper);
    loop {
        let candidate = rng.next_u64();
        if candidate < zone {
            return (candidate % upper) as usize;
        }
    }
}

pub(super) fn sample_half_challenge(
    lambda_win: usize,
    rng: &mut impl rand_core::CryptoRngCore,
) -> Result<CutAndChooseChallenge, ProofError> {
    if lambda_win == 0
        || !lambda_win.is_multiple_of(2)
        || lambda_win > crate::MAX_CUT_AND_CHOOSE_LAMBDA_WIN as usize
    {
        return Err(ProofError::InvalidParameter);
    }
    let target = lambda_win / 2;
    let mut indices = (0..lambda_win).collect::<Vec<_>>();
    for index in 0..target {
        let swap_index = index + sample_bounded_index(lambda_win - index, rng);
        indices.swap(index, swap_index);
    }

    let mut selected = indices[..target]
        .iter()
        .map(|index| *index as u32)
        .collect::<Vec<_>>();
    selected.sort_unstable();
    Ok(CutAndChooseChallenge { selected })
}

pub(super) fn validate_half_challenge(
    lambda_win: usize,
    challenge: &CutAndChooseChallenge,
) -> Result<BTreeSet<usize>, ProofError> {
    if lambda_win == 0
        || !lambda_win.is_multiple_of(2)
        || lambda_win > crate::MAX_CUT_AND_CHOOSE_LAMBDA_WIN as usize
    {
        return Err(ProofError::InvalidParameter);
    }
    if challenge.selected.len() != lambda_win / 2 {
        return Err(ProofError::InvalidParameter);
    }
    let mut selected = BTreeSet::new();
    let mut previous = None;
    for index in &challenge.selected {
        let index = *index as usize;
        if index >= lambda_win || previous.is_some_and(|prev| index <= prev) {
            return Err(ProofError::InvalidParameter);
        }
        selected.insert(index);
        previous = Some(index);
    }
    Ok(selected)
}

pub(super) fn opened_indexes_match_selection(
    opened_indexes: impl Iterator<Item = usize>,
    selection_set: &BTreeSet<usize>,
) -> bool {
    let mut seen = BTreeSet::new();
    for index in opened_indexes {
        if !selection_set.contains(&index) || !seen.insert(index) {
            return false;
        }
    }
    seen == *selection_set
}

pub(super) fn unopened_indexes_are_complement(
    unopened_indexes: impl Iterator<Item = usize>,
    selection_set: &BTreeSet<usize>,
    commitment_len: usize,
) -> bool {
    let mut seen = BTreeSet::new();
    for index in unopened_indexes {
        if selection_set.contains(&index) || !seen.insert(index) {
            return false;
        }
    }
    seen.len() == commitment_len - selection_set.len()
}

pub(super) fn commitment_matches_opening(
    commitment: &RWinCommitment,
    r: &k256::Scalar,
    t: &k256::ProjectivePoint,
) -> Result<bool, ProofError> {
    let r_commit = commitment.r_commit.decode()?;
    let u = commitment.u.decode()?;
    Ok(ag_crypto::point_from_scalar(r) == r_commit && ag_crypto::h_point(t).add(r) == u)
}

pub(super) fn unopened_response_matches(
    commitment: &RWinCommitment,
    y_win_point: &k256::ProjectivePoint,
    alpha: &k256::Scalar,
    s: &k256::Scalar,
) -> Result<bool, ProofError> {
    let a_point = commitment.a_point.decode()?;
    let r_commit = commitment.r_commit.decode()?;
    Ok(ag_crypto::point_from_scalar(alpha) == a_point
        && (*y_win_point + r_commit) == ag_crypto::point_from_scalar(s))
}
