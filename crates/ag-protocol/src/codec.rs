use std::time::{SystemTime, UNIX_EPOCH};

use ag_crypto::encode_len_prefixed;
use ciborium::{de::from_reader, ser::into_writer};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::{PersistedSession, ProtocolError, TranscriptEnvelope, TranscriptFlow, TranscriptLabel};

pub fn append_transcript<T: Serialize>(
    session: &mut PersistedSession,
    step: TranscriptLabel,
    message: &T,
) -> Result<(), ProtocolError> {
    append_protocol_message(session, step, TranscriptFlow::Local, step, message)
}

pub fn append_protocol_message<T: Serialize>(
    session: &mut PersistedSession,
    step: TranscriptLabel,
    flow: TranscriptFlow,
    message_type: TranscriptLabel,
    message: &T,
) -> Result<(), ProtocolError> {
    let payload = encode_cbor(message)?;
    let wire_bytes = match flow {
        TranscriptFlow::Local => 0,
        TranscriptFlow::DealerToParty | TranscriptFlow::PartyToDealer => {
            encode_len_prefixed(&[message_type.as_str().as_bytes(), &payload]).len() as u64
        }
    };
    session.transcript.push(TranscriptEnvelope {
        step,
        flow,
        message_type,
        wire_bytes,
        payload,
    });
    session.updated_at_unix = now_unix();
    Ok(())
}

pub fn new_persisted_session(
    params: crate::SessionParameters,
    pk_d_pay: &k256::ProjectivePoint,
    pk_d_oprf: &k256::ProjectivePoint,
    pk_p: &k256::ProjectivePoint,
) -> PersistedSession {
    PersistedSession {
        params,
        dealer_state: crate::DealerState::Init,
        party_state: crate::PartyState::Init,
        pk_d_pay: ag_crypto::PointBytes::compressed(pk_d_pay),
        pk_d_oprf: ag_crypto::PointBytes::compressed(pk_d_oprf),
        pk_p: ag_crypto::PointBytes::compressed(pk_p),
        artifacts: crate::SessionArtifacts::default(),
        transcript: Vec::new(),
        updated_at_unix: now_unix(),
    }
}

pub fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut bytes = Vec::new();
    into_writer(value, &mut bytes).map_err(|_| ProtocolError::Serialization)?;
    Ok(bytes)
}

pub fn decode_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ProtocolError> {
    from_reader(bytes).map_err(|_| ProtocolError::Serialization)
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs() as i64
}

pub fn log_state(session: &PersistedSession) {
    info!(
        sid = hex::encode(session.params.sid),
        dealer_state = ?session.dealer_state,
        party_state = ?session.party_state,
        "session state updated"
    );
}
