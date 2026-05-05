use std::path::Path;

use ag_crypto::SessionId;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{
    PersistedSession, ProtocolError, TranscriptEnvelope, TranscriptFlow, TranscriptLabel,
    append_protocol_message, decode_cbor, encode_cbor,
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PersistedSessionState {
    pub(crate) params: crate::SessionParameters,
    pub(crate) dealer_state: crate::DealerState,
    pub(crate) party_state: crate::PartyState,
    pub(crate) pk_d_pay: ag_crypto::PointBytes,
    pub(crate) pk_d_oprf: ag_crypto::PointBytes,
    pub(crate) pk_p: ag_crypto::PointBytes,
    pub(crate) artifacts: crate::SessionArtifacts,
    pub(crate) updated_at_unix: i64,
}

impl From<&PersistedSession> for PersistedSessionState {
    fn from(session: &PersistedSession) -> Self {
        Self {
            params: session.params.clone(),
            dealer_state: session.dealer_state.clone(),
            party_state: session.party_state.clone(),
            pk_d_pay: session.pk_d_pay.clone(),
            pk_d_oprf: session.pk_d_oprf.clone(),
            pk_p: session.pk_p.clone(),
            artifacts: session.artifacts.clone(),
            updated_at_unix: session.updated_at_unix,
        }
    }
}

impl PersistedSessionState {
    pub(crate) fn into_session(self, transcript: Vec<TranscriptEnvelope>) -> PersistedSession {
        PersistedSession {
            params: self.params,
            dealer_state: self.dealer_state,
            party_state: self.party_state,
            pk_d_pay: self.pk_d_pay,
            pk_d_oprf: self.pk_d_oprf,
            pk_p: self.pk_p,
            artifacts: self.artifacts,
            transcript,
            updated_at_unix: self.updated_at_unix,
        }
    }
}

#[derive(Debug)]
pub struct SessionStore {
    conn: Connection,
}

impl SessionStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ProtocolError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sessions (
                sid BLOB PRIMARY KEY,
                payload BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS transcript_events (
                sid BLOB NOT NULL,
                seq INTEGER NOT NULL,
                payload BLOB NOT NULL,
                PRIMARY KEY (sid, seq)
            );",
        )?;
        Ok(Self { conn })
    }

    pub fn persist(&self, session: &PersistedSession) -> Result<(), ProtocolError> {
        let tx = self.conn.unchecked_transaction()?;
        write_session(&tx, session)?;
        tx.commit()?;
        Ok(())
    }

    pub fn append_dealer_response_once<T: Serialize>(
        &self,
        session: &mut PersistedSession,
        response: &T,
    ) -> Result<(), ProtocolError> {
        if session.artifacts.response_served {
            return Err(ProtocolError::InvalidState);
        }

        let mut next = session.clone();
        append_protocol_message(
            &mut next,
            TranscriptLabel::DealerResponse,
            TranscriptFlow::DealerToParty,
            TranscriptLabel::DealerResponse,
            response,
        )?;
        next.artifacts.response_served = true;

        let tx = self.conn.unchecked_transaction()?;
        let existing_payload = tx
            .query_row(
                "SELECT payload FROM sessions WHERE sid = ?1",
                params![next.params.sid.to_vec()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let Some(bytes) = existing_payload else {
            return Err(ProtocolError::InvalidState);
        };
        let existing: PersistedSessionState = decode_cbor(&bytes)?;
        if existing.artifacts.response_served {
            return Err(ProtocolError::InvalidState);
        }
        write_session(&tx, &next)?;
        tx.commit()?;
        *session = next;
        Ok(())
    }

    pub fn load(&self, sid: &SessionId) -> Result<Option<PersistedSession>, ProtocolError> {
        let payload = self
            .conn
            .query_row(
                "SELECT payload FROM sessions WHERE sid = ?1",
                params![sid.to_vec()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let Some(bytes) = payload else {
            return Ok(None);
        };
        let state: PersistedSessionState = decode_cbor(&bytes)?;
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM transcript_events WHERE sid = ?1 ORDER BY seq ASC")?;
        let transcript = stmt
            .query_map(params![sid.to_vec()], |row| row.get::<_, Vec<u8>>(0))?
            .map(|row| {
                row.map_err(ProtocolError::from)
                    .and_then(|bytes| decode_cbor(&bytes))
            })
            .collect::<Result<Vec<TranscriptEnvelope>, _>>()?;
        Ok(Some(state.into_session(transcript)))
    }
}

fn write_session(
    tx: &rusqlite::Transaction<'_>,
    session: &PersistedSession,
) -> Result<(), ProtocolError> {
    let payload = encode_cbor(&PersistedSessionState::from(session))?;
    tx.execute(
        "INSERT INTO sessions (sid, payload, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(sid) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at",
        params![session.params.sid.to_vec(), payload, session.updated_at_unix],
    )?;
    tx.execute(
        "DELETE FROM transcript_events WHERE sid = ?1",
        params![session.params.sid.to_vec()],
    )?;
    for (seq, envelope) in session.transcript.iter().enumerate() {
        let payload = encode_cbor(envelope)?;
        tx.execute(
            "INSERT INTO transcript_events (sid, seq, payload)
             VALUES (?1, ?2, ?3)",
            params![session.params.sid.to_vec(), seq as i64, payload],
        )?;
    }
    Ok(())
}
