use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::privacy::{canonical_identifier, identifier_hash};
use crate::registry::Registry;
use crate::{Result, SatsPathError, SignedPaymentProfile};

use super::{
    IdentifierAttestation, NameEvent, TransparencyCheckpoint, TransparencyError, TransparencyLog,
};

pub const DB_FILE: &str = "satspath-transparency-v1.sqlite3";

fn db_error(error: impl std::fmt::Display) -> SatsPathError {
    SatsPathError::RegistryError(format!("transparency database: {error}"))
}

pub struct TransactionalTransparencyStore {
    home: PathBuf,
    path: PathBuf,
    log_id: String,
    read_only: bool,
}

/// Public verification evidence consumed atomically with a registration.
pub struct AliasAuthorization<'a> {
    pub challenge_id: &'a str,
    pub challenge_json: &'a str,
    pub attestation: &'a IdentifierAttestation,
    pub claimed_invite: Option<&'a crate::profile::InviteRecord>,
    pub local_wallet_json: Option<&'a str>,
    pub local_wallet_before_json: Option<&'a str>,
    pub now: i64,
}

/// Both ends of the authorized public-wallet transition. A missing predecessor
/// marks a legacy row: it may only be cleared if the successor is already applied.
pub struct RegistrationWalletActivation {
    pub wallet_json: String,
    pub predecessor_json: Option<String>,
    pub profile: SignedPaymentProfile,
}

impl TransactionalTransparencyStore {
    pub fn open(home: &Path) -> Result<Self> {
        std::fs::create_dir_all(home)?;
        let path = home.join(DB_FILE);
        let mut connection = Connection::open(&path).map_err(db_error)?;
        connection
            .pragma_update(None, "journal_mode", "WAL")
            .map_err(db_error)?;
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(db_error)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY);
             CREATE TABLE IF NOT EXISTS profiles(identifier_hash TEXT PRIMARY KEY, alias TEXT NOT NULL, profile_json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS name_events(event_index INTEGER PRIMARY KEY, signed_event_hash TEXT NOT NULL UNIQUE, identifier_hash TEXT NOT NULL, event_json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS checkpoints(checkpoint_index INTEGER PRIMARY KEY, checkpoint_hash TEXT NOT NULL UNIQUE, log_size INTEGER NOT NULL, checkpoint_json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS pins(log_id TEXT PRIMARY KEY, pin_json TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS anchors(txid TEXT PRIMARY KEY, anchor_json TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS identifier_attestations(attestation_hash TEXT PRIMARY KEY, attestation_json TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS alias_challenges(challenge_id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, payload_json TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS claimed_invites(invite_id TEXT PRIMARY KEY, invite_json TEXT NOT NULL);
               CREATE TABLE IF NOT EXISTS registration_wallet(id INTEGER PRIMARY KEY CHECK(id=1), wallet_json TEXT NOT NULL, profile_json TEXT NOT NULL, predecessor_json TEXT);
             CREATE TABLE IF NOT EXISTS operator_state(log_id TEXT PRIMARY KEY, operator_pubkey TEXT, operator_sequence INTEGER NOT NULL DEFAULT 0);
             INSERT OR IGNORE INTO schema_migrations(version) VALUES (1);"
        ).map_err(db_error)?;
        let has_predecessor = {
            let mut statement = transaction
                .prepare("PRAGMA table_info(registration_wallet)")
                .map_err(db_error)?;
            let columns = statement
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(db_error)?;
            columns
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(db_error)?
                .iter()
                .any(|name| name == "predecessor_json")
        };
        if !has_predecessor {
            transaction
                .execute_batch("ALTER TABLE registration_wallet ADD COLUMN predecessor_json TEXT;")
                .map_err(db_error)?;
        }
        transaction
            .execute(
                "INSERT OR IGNORE INTO schema_migrations(version) VALUES (2)",
                [],
            )
            .map_err(db_error)?;
        let log_id: Option<String> = transaction
            .query_row("SELECT log_id FROM operator_state LIMIT 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(db_error)?;
        let log_id = log_id.unwrap_or_else(|| format!("satspath:local:{}", uuid::Uuid::new_v4()));
        transaction
            .execute(
                "INSERT OR IGNORE INTO operator_state(log_id, operator_sequence) VALUES (?1, 0)",
                [&log_id],
            )
            .map_err(db_error)?;
        transaction.commit().map_err(db_error)?;
        let store = Self {
            home: home.to_owned(),
            path,
            log_id,
            read_only: false,
        };
        store.load_log()?;
        Ok(store)
    }

    pub fn log_id(&self) -> &str {
        &self.log_id
    }

    /// Open existing state without migrations, directory creation or write access.
    pub fn open_read_only(home: &Path) -> Result<Self> {
        let path = home.join(DB_FILE);
        let connection =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(db_error)?;
        let log_id = connection
            .query_row("SELECT log_id FROM operator_state LIMIT 1", [], |row| {
                row.get(0)
            })
            .map_err(db_error)?;
        let store = Self {
            home: home.to_owned(),
            path,
            log_id,
            read_only: true,
        };
        store.load_log()?;
        Ok(store)
    }

    /// Look up a local pin without initializing missing state. Existing corrupt
    /// or unreadable state is an error, not an absent profile.
    pub fn profile_read_only(home: &Path, alias: &str) -> Result<Option<SignedPaymentProfile>> {
        if !home.join(DB_FILE).try_exists()? {
            return Ok(None);
        }
        Self::open_read_only(home)?.profile(alias)
    }

    fn connection(&self) -> Result<Connection> {
        if self.read_only {
            return Connection::open_with_flags(
                &self.path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .map_err(db_error);
        }
        Connection::open(&self.path).map_err(db_error)
    }

    pub fn profile(&self, alias: &str) -> Result<Option<SignedPaymentProfile>> {
        let connection = self.connection()?;
        let key = identifier_hash(&canonical_identifier(alias));
        let raw: Option<String> = connection
            .query_row(
                "SELECT profile_json FROM profiles WHERE identifier_hash=?1",
                [key],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_error)?;
        raw.map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
    }

    pub fn identifier_attestation(&self, hash: &str) -> Result<Option<IdentifierAttestation>> {
        let connection = self.connection()?;
        let raw: Option<String> = connection
            .query_row(
                "SELECT attestation_json FROM identifier_attestations WHERE attestation_hash=?1",
                [hash],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_error)?;
        raw.map(|value| serde_json::from_str(&value).map_err(Into::into))
            .transpose()
    }

    pub fn store_identifier_attestation(&self, attestation: &IdentifierAttestation) -> Result<()> {
        let hash = attestation.attestation_hash()?;
        let json = serde_json::to_string(attestation)?;
        self.connection()?.execute(
            "INSERT OR REPLACE INTO identifier_attestations(attestation_hash,attestation_json) VALUES (?1,?2)",
            params![hash, json],
        ).map_err(db_error)?;
        Ok(())
    }

    /// Bounded durable pending authorizations. Expired entries are never reusable.
    pub fn save_alias_challenge(
        &self,
        id: &str,
        payload: &str,
        expires: i64,
        now: i64,
    ) -> Result<()> {
        let mut connection = self.connection()?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        tx.execute("DELETE FROM alias_challenges WHERE expires_at<=?1", [now])
            .map_err(db_error)?;
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM alias_challenges", [], |r| r.get(0))
            .map_err(db_error)?;
        if count >= 128 || payload.len() > 50 * 1024 || expires <= now {
            return Err(db_error("pending alias challenge limit or invalid expiry"));
        }
        tx.execute(
            "INSERT INTO alias_challenges VALUES (?1,?2,?3)",
            params![id, expires, payload],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)
    }

    pub fn alias_challenge(&self, id: &str, now: i64) -> Result<Option<String>> {
        self.connection()?
            .query_row(
                "SELECT payload_json FROM alias_challenges WHERE challenge_id=?1 AND expires_at>?2",
                params![id, now],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_error)
    }

    pub fn claimed_invite(&self, id: &str) -> Result<Option<crate::profile::InviteRecord>> {
        let raw: Option<String> = self
            .connection()?
            .query_row(
                "SELECT invite_json FROM claimed_invites WHERE invite_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_error)?;
        raw.map(|raw| serde_json::from_str(&raw).map_err(Into::into))
            .transpose()
    }

    pub fn claimed_invites(&self) -> Result<Vec<crate::profile::InviteRecord>> {
        Self::read_claimed_invites(&self.connection()?)
    }

    /// Metadata-only inspection: no log replay, migrations or file creation.
    /// This must never replace profile/history verification on a payable route.
    pub fn claimed_invite_read_only(
        home: &Path,
        id: &str,
    ) -> Result<Option<crate::profile::InviteRecord>> {
        let Some(connection) = Self::claim_metadata_connection(home)? else {
            return Ok(None);
        };
        let raw: Option<String> = connection
            .query_row(
                "SELECT invite_json FROM claimed_invites WHERE invite_id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_error)?;
        raw.map(|raw| serde_json::from_str(&raw).map_err(Into::into))
            .transpose()
    }

    /// Owner-only notification recovery need not replay unrelated profile history.
    pub fn claimed_invites_read_only(home: &Path) -> Result<Vec<crate::profile::InviteRecord>> {
        let Some(connection) = Self::claim_metadata_connection(home)? else {
            return Ok(vec![]);
        };
        Self::read_claimed_invites(&connection)
    }

    /// Incremental owner-only mirror recovery. Committed claim rows are append-only;
    /// their SQLite rowids provide an indexed cursor, not payment-verification evidence.
    pub fn claimed_invites_after_read_only(
        home: &Path,
        cursor: i64,
        anchor: Option<&str>,
    ) -> Result<Vec<(i64, crate::profile::InviteRecord)>> {
        let Some(connection) = Self::claim_metadata_connection(home)? else {
            return Ok(vec![]);
        };
        // Rowids can change after a restore or VACUUM. Trust a watermark only
        // while it still points to its receipt; otherwise idempotently rebuild.
        let anchor_matches: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM claimed_invites WHERE rowid=?1 AND invite_id=?2)",
                params![cursor, anchor],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        let cursor = if anchor_matches { cursor } else { 0 };
        let mut statement = connection
            .prepare(
                "SELECT rowid,invite_json FROM claimed_invites WHERE rowid > ?1 ORDER BY rowid",
            )
            .map_err(db_error)?;
        let rows = statement
            .query_map([cursor], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(db_error)?;
        rows.map(|row| {
            let (cursor, raw) = row.map_err(db_error)?;
            Ok((cursor, serde_json::from_str(&raw)?))
        })
        .collect()
    }

    fn claim_metadata_connection(home: &Path) -> Result<Option<Connection>> {
        let path = home.join(DB_FILE);
        if !path.try_exists()? {
            return Ok(None);
        }
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map(Some)
            .map_err(db_error)
    }

    fn read_claimed_invites(connection: &Connection) -> Result<Vec<crate::profile::InviteRecord>> {
        let mut statement = connection
            .prepare("SELECT invite_json FROM claimed_invites")
            .map_err(db_error)?;
        let rows = statement
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(db_error)?;
        rows.map(|row| serde_json::from_str(&row.map_err(db_error)?).map_err(Into::into))
            .collect()
    }

    /// Recoverable mirror activation, committed with self-registration security state.
    pub fn registration_wallet(&self) -> Result<Option<RegistrationWalletActivation>> {
        let row: Option<(String, String, Option<String>)> = self
            .connection()?
            .query_row(
                "SELECT wallet_json,profile_json,predecessor_json FROM registration_wallet WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(db_error)?;
        row.map(|(wallet_json, profile, predecessor_json)| {
            Ok(RegistrationWalletActivation {
                wallet_json,
                predecessor_json,
                profile: serde_json::from_str(&profile)?,
            })
        })
        .transpose()
    }

    pub fn clear_registration_wallet(&self, wallet_json: &str) -> Result<()> {
        self.connection()?
            .execute(
                "DELETE FROM registration_wallet WHERE id=1 AND wallet_json=?1",
                [wallet_json],
            )
            .map_err(db_error)?;
        Ok(())
    }
    fn load_log_from_connection(&self, connection: &Connection) -> Result<TransparencyLog> {
        let mut event_statement = connection
            .prepare("SELECT event_json FROM name_events ORDER BY event_index")
            .map_err(db_error)?;
        let events = event_statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db_error)?
            .map(|row| {
                row.map_err(db_error)
                    .and_then(|raw| serde_json::from_str(&raw).map_err(Into::into))
            })
            .collect::<Result<Vec<NameEvent>>>()?;
        let mut checkpoint_statement = connection
            .prepare("SELECT checkpoint_json FROM checkpoints ORDER BY checkpoint_index")
            .map_err(db_error)?;
        let checkpoints = checkpoint_statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db_error)?
            .map(|row| {
                row.map_err(db_error)
                    .and_then(|raw| serde_json::from_str(&raw).map_err(Into::into))
            })
            .collect::<Result<Vec<TransparencyCheckpoint>>>()?;
        let log = TransparencyLog::from_parts(
            self.home.join("transparency"),
            self.log_id.clone(),
            events,
            checkpoints,
        )?;
        let mut profile_statement = connection
            .prepare("SELECT identifier_hash,profile_json FROM profiles")
            .map_err(db_error)?;
        let profiles = profile_statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(db_error)?;
        for row in profiles {
            let (identifier, raw) = row.map_err(db_error)?;
            let profile: SignedPaymentProfile = serde_json::from_str(&raw)?;
            let latest = log.history(&identifier).last().copied().ok_or_else(|| {
                TransparencyError::BrokenIdentifierHistory(
                    "profile exists without event history".into(),
                )
            })?;
            if !super::verify_event_profile(latest, &profile)?
                || profile.profile.sequence != Some(latest.sequence)
            {
                return Err(TransparencyError::ProfileHashMismatch.into());
            }
        }
        Ok(log)
    }

    pub fn load_log(&self) -> Result<TransparencyLog> {
        let connection = self.connection()?;
        self.load_log_from_connection(&connection)
    }

    /// Atomically commits the complete security state. SQLite's WAL recovers
    /// committed transactions and discards partial transactions after crashes.
    pub fn commit_profile_event_checkpoint(
        &self,
        alias: &str,
        profile: &SignedPaymentProfile,
        event: &NameEvent,
        checkpoint: &TransparencyCheckpoint,
    ) -> Result<()> {
        Registry::validate_profile_write(alias, profile)?;
        self.commit_profile_event_checkpoint_inner(profile, event, checkpoint, None, None, None)
    }

    pub fn commit_authorized_profile(
        &self,
        profile: &SignedPaymentProfile,
        event: &NameEvent,
        checkpoint: &TransparencyCheckpoint,
        authorization: AliasAuthorization<'_>,
    ) -> Result<()> {
        self.commit_profile_event_checkpoint_inner(
            profile,
            event,
            checkpoint,
            Some(authorization),
            None,
            None,
        )
    }

    pub fn commit_attested_profile(
        &self,
        profile: &SignedPaymentProfile,
        event: &NameEvent,
        checkpoint: &TransparencyCheckpoint,
        attestation: &IdentifierAttestation,
    ) -> Result<()> {
        self.commit_profile_event_checkpoint_inner(
            profile,
            event,
            checkpoint,
            None,
            Some(attestation),
            None,
        )
    }

    /// Atomically commits a local profile update together with a single-slot
    /// `registration_wallet` journal entry so `wallet.json` can be recovered if
    /// the process crashes before saving the mirror.
    pub fn commit_local_profile_update(
        &self,
        profile: &SignedPaymentProfile,
        event: &NameEvent,
        checkpoint: &TransparencyCheckpoint,
        attestation: Option<&IdentifierAttestation>,
        local_wallet_json: &str,
        local_wallet_before_json: &str,
    ) -> Result<()> {
        self.commit_profile_event_checkpoint_inner(
            profile,
            event,
            checkpoint,
            None,
            attestation,
            Some((local_wallet_json, local_wallet_before_json)),
        )
    }

    fn commit_profile_event_checkpoint_inner(
        &self,
        profile: &SignedPaymentProfile,
        event: &NameEvent,
        checkpoint: &TransparencyCheckpoint,
        authorization: Option<AliasAuthorization<'_>>,
        renewed_attestation: Option<&IdentifierAttestation>,
        local_wallet_transition: Option<(&str, &str)>,
    ) -> Result<()> {
        let alias = profile.profile.alias.as_str();
        Registry::validate_profile_write(alias, profile)?;
        let current = self.load_log()?;
        let candidate = current.prepare_append(event.clone(), profile)?;
        if checkpoint.log_id != self.log_id
            || checkpoint.log_size != candidate.events().len() as u64
            || checkpoint.log_root != candidate.prepare_checkpoint_pub_root()?
            || !super::verify_checkpoint(checkpoint)?
        {
            return Err(TransparencyError::CorruptCheckpointChain(
                "candidate checkpoint does not commit candidate event prefix".into(),
            )
            .into());
        }
        let expected_previous = current
            .checkpoints()
            .last()
            .map(TransparencyCheckpoint::checkpoint_hash)
            .transpose()?;
        if checkpoint.previous_checkpoint_hash != expected_previous {
            return Err(TransparencyError::CorruptCheckpointChain(
                "candidate checkpoint predecessor mismatch".into(),
            )
            .into());
        }
        if let Some(previous) = current.checkpoints().last() {
            let pin = super::PinnedCheckpoint {
                log_id: previous.log_id.clone(),
                operator_pubkey: previous.operator_pubkey.clone(),
                operator_sequence: previous.operator_sequence,
                tree_size: previous.log_size,
                root_hash: previous.log_root.clone(),
                checkpoint_hash: previous.checkpoint_hash()?,
                first_seen_at: previous.created_at,
                last_seen_at: previous.created_at,
            };
            let consistency = candidate.consistency(previous.log_size, checkpoint.log_size)?;
            super::verify_checkpoint_transition(&pin, checkpoint, Some(&consistency))?;
        } else if checkpoint.operator_sequence != 0 || checkpoint.operator_rotation.is_some() {
            return Err(TransparencyError::InvalidOperatorRotation.into());
        }
        let key = identifier_hash(&canonical_identifier(alias));
        let event_hash = event.signed_event_hash()?;
        let checkpoint_hash = checkpoint.checkpoint_hash()?;
        let profile_json = serde_json::to_string(profile)?;
        let event_json = serde_json::to_string(event)?;
        let checkpoint_json = serde_json::to_string(checkpoint)?;
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        let event_index: i64 = transaction
            .query_row("SELECT COUNT(*) FROM name_events", [], |row| row.get(0))
            .map_err(db_error)?;
        let checkpoint_index: i64 = transaction
            .query_row("SELECT COUNT(*) FROM checkpoints", [], |row| row.get(0))
            .map_err(db_error)?;
        if event_index != current.events().len() as i64
            || checkpoint_index != current.checkpoints().len() as i64
        {
            return Err(TransparencyError::CorruptStore(
                "concurrent transparency transaction; retry required".into(),
            )
            .into());
        }
        let stored_previous: Option<String> = transaction
            .query_row(
                "SELECT checkpoint_hash FROM checkpoints ORDER BY checkpoint_index DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_error)?;
        if stored_previous != expected_previous {
            return Err(
                TransparencyError::CorruptStore("checkpoint changed concurrently".into()).into(),
            );
        }
        if let Some(attestation) = renewed_attestation {
            let trusted = super::TrustedVerifier {
                verifier_id: "local-https-domain".into(),
                public_key: checkpoint.operator_pubkey.clone(),
                allowed_methods: vec![super::IdentifierVerificationMethod::Domain],
            };
            if !super::verify_attestation_binding(
                attestation,
                event,
                &[trusted],
                checkpoint.created_at,
            )? {
                return Err(db_error(
                    "renewed alias attestation does not bind the event",
                ));
            }
            transaction
                .execute(
                    "INSERT INTO identifier_attestations VALUES (?1,?2)",
                    params![
                        attestation.attestation_hash()?,
                        serde_json::to_string(attestation)?
                    ],
                )
                .map_err(db_error)?;
        }
        if authorization.is_some() && local_wallet_transition.is_some() {
            return Err(db_error(
                "local wallet journal cannot be combined with alias authorization",
            ));
        }
        if let Some(auth) = authorization {
            // Independently bind the consumed durable challenge to the exact
            // profile and planned event. A verifier receipt cannot authorize a
            // different action, predecessor, sequence, identity or invitation.
            let pending: serde_json::Value = serde_json::from_str(auth.challenge_json)?;
            let mut planned_event = serde_json::to_value(event)?;
            planned_event["identifier_attestation_hash"] = serde_json::Value::Null;
            planned_event["owner_signature"] = serde_json::Value::String(String::new());
            if pending["challenge_id"].as_str() != Some(auth.challenge_id)
                || pending["signed_profile"] != serde_json::to_value(profile)?
                || pending["event"] != planned_event
                || pending["expires_at"]
                    .as_i64()
                    .is_none_or(|end| end <= auth.now)
                || auth.attestation.nonce != auth.challenge_id
            {
                return Err(db_error("registration differs from authorized challenge"));
            }
            if let Some(receipt) = auth.claimed_invite {
                let mut invited: crate::profile::InviteRecord =
                    serde_json::from_value(pending["invite"].clone())?;
                if !matches!(
                    invited.status,
                    crate::profile::InviteStatus::Created | crate::profile::InviteStatus::EmailSent
                ) {
                    return Err(db_error("challenge invitation was not active"));
                }
                invited.status = receipt.status.clone();
                invited.claimed_at = receipt.claimed_at;
                invited.claimed_profile_pubkey = receipt.claimed_profile_pubkey.clone();
                if serde_json::to_value(invited)? != serde_json::to_value(receipt)?
                    || auth.local_wallet_json.is_some()
                    || auth.local_wallet_before_json.is_some()
                {
                    return Err(db_error("claim changed invitation or operator wallet"));
                }
            } else if !pending["invite"].is_null()
                || auth
                    .local_wallet_json
                    .map(serde_json::from_str::<serde_json::Value>)
                    .transpose()?
                    .as_ref()
                    != Some(&pending["wallet"])
                || auth
                    .local_wallet_before_json
                    .map(serde_json::from_str::<serde_json::Value>)
                    .transpose()?
                    .as_ref()
                    != Some(&pending["wallet_before"])
            {
                return Err(db_error("self-registration wallet or invite mismatch"));
            }
            let trusted = super::TrustedVerifier {
                verifier_id: "local-https-domain".into(),
                public_key: checkpoint.operator_pubkey.clone(),
                allowed_methods: vec![super::IdentifierVerificationMethod::Domain],
            };
            if !super::verify_attestation_binding(auth.attestation, event, &[trusted], auth.now)? {
                return Err(db_error(
                    "alias attestation is not bound to the authorized event",
                ));
            }
            let consumed = transaction.execute(
                "DELETE FROM alias_challenges WHERE challenge_id=?1 AND payload_json=?2 AND expires_at>?3",
                params![auth.challenge_id, auth.challenge_json, auth.now],
            ).map_err(db_error)?;
            if consumed != 1 {
                return Err(db_error(
                    "alias challenge expired, changed or already consumed",
                ));
            }
            transaction
                .execute(
                    "INSERT INTO identifier_attestations VALUES (?1,?2)",
                    params![
                        auth.attestation.attestation_hash()?,
                        serde_json::to_string(auth.attestation)?
                    ],
                )
                .map_err(db_error)?;
            if let Some(invite) = auth.claimed_invite {
                if invite.identifier_hash != event.identifier_hash
                    || invite.claimed_profile_pubkey.as_deref() != Some(&event.identity_pubkey)
                    || invite.status != crate::profile::InviteStatus::ClaimedWithPublicProfile
                    || invite
                        .claimed_at
                        .is_none_or(|time| time < invite.created_at || time > auth.now)
                    || invite.expires_at <= auth.now
                {
                    return Err(db_error("claim receipt does not bind the registration"));
                }
                transaction
                    .execute(
                        "INSERT INTO claimed_invites VALUES (?1,?2)",
                        params![invite.invite_id, serde_json::to_string(invite)?],
                    )
                    .map_err(db_error)?;
            }
            if let Some(wallet) = auth.local_wallet_json {
                transaction
                    .execute(
                        "INSERT INTO registration_wallet(id,wallet_json,profile_json,predecessor_json) VALUES (1,?1,?2,?3)",
                        params![wallet, profile_json, auth.local_wallet_before_json],
                    )
                    .map_err(db_error)?;
            }
        }
        if let Some((wallet, before)) = local_wallet_transition {
            let wallet_val: serde_json::Value = serde_json::from_str(wallet)?;
            let before_val: serde_json::Value = serde_json::from_str(before)?;
            if !wallet_val.is_object() || !before_val.is_object() {
                return Err(db_error(
                    "local wallet journal entries must be JSON objects",
                ));
            }
            if wallet_val.get("alias").and_then(serde_json::Value::as_str)
                != Some(profile.profile.alias.as_str())
                || wallet_val
                    .get("identity_pubkey")
                    .and_then(serde_json::Value::as_str)
                    != Some(profile.profile.identity_pubkey.as_str())
                || before_val
                    .get("identity_pubkey")
                    .and_then(serde_json::Value::as_str)
                    != Some(profile.profile.identity_pubkey.as_str())
            {
                return Err(db_error(
                    "local wallet journal does not match the committed profile identity",
                ));
            }
            crate::validation::assert_no_private_material(wallet)?;
            crate::validation::assert_no_private_material(before)?;
            transaction
                .execute(
                    "INSERT INTO registration_wallet(id,wallet_json,profile_json,predecessor_json) VALUES (1,?1,?2,?3)",
                    params![wallet, profile_json, before],
                )
                .map_err(db_error)?;
        }
        transaction.execute("INSERT INTO name_events(event_index,signed_event_hash,identifier_hash,event_json) VALUES (?1,?2,?3,?4)", params![event_index, event_hash, event.identifier_hash, event_json]).map_err(db_error)?;
        transaction.execute("INSERT INTO profiles(identifier_hash,alias,profile_json) VALUES (?1,?2,?3) ON CONFLICT(identifier_hash) DO UPDATE SET alias=excluded.alias,profile_json=excluded.profile_json", params![key, canonical_identifier(alias), profile_json]).map_err(db_error)?;
        transaction.execute("INSERT INTO checkpoints(checkpoint_index,checkpoint_hash,log_size,checkpoint_json) VALUES (?1,?2,?3,?4)", params![checkpoint_index, checkpoint_hash, checkpoint.log_size, checkpoint_json]).map_err(db_error)?;
        transaction
            .execute(
                "UPDATE operator_state SET operator_pubkey=?1,operator_sequence=?2 WHERE log_id=?3",
                params![
                    checkpoint.operator_pubkey,
                    checkpoint.operator_sequence,
                    self.log_id
                ],
            )
            .map_err(db_error)?;
        transaction.commit().map_err(db_error)
    }

    pub fn replace_latest_checkpoint(
        &self,
        previous_hash: &str,
        checkpoint: &TransparencyCheckpoint,
    ) -> Result<()> {
        if !super::verify_checkpoint(checkpoint)? {
            return Err(TransparencyError::InvalidCheckpointSignature.into());
        }
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        let latest: Option<(i64, String)> = transaction.query_row(
            "SELECT checkpoint_index,checkpoint_hash FROM checkpoints ORDER BY checkpoint_index DESC LIMIT 1",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().map_err(db_error)?;
        let (index, stored_hash) = latest.ok_or_else(|| {
            TransparencyError::CorruptCheckpointChain("no checkpoint to replace".into())
        })?;
        if stored_hash != previous_hash {
            return Err(TransparencyError::CorruptCheckpointChain(
                "checkpoint changed concurrently".into(),
            )
            .into());
        }
        let stored_json: String = transaction
            .query_row(
                "SELECT checkpoint_json FROM checkpoints WHERE checkpoint_index=?1",
                params![index],
                |r| r.get(0),
            )
            .map_err(db_error)?;
        let stored: TransparencyCheckpoint = serde_json::from_str(&stored_json)?;
        validate_replacement_anchor(previous_hash, &stored, checkpoint)?;

        // Validate the candidate log to ensure full replay and Catena integrity before committing
        let mut candidate = self.load_log_from_connection(&transaction)?;
        candidate.replace_checkpoint_by_hash_in_memory(previous_hash, checkpoint.clone())?;
        candidate.verify_checkpoint_chain_integrity()?;

        let new_hash = checkpoint.checkpoint_hash()?;
        if new_hash != previous_hash {
            return Err(TransparencyError::CorruptCheckpointChain(
                "replacement may only change the Bitcoin receipt and signature".into(),
            )
            .into());
        }
        let json = serde_json::to_string(checkpoint)?;
        transaction.execute("UPDATE checkpoints SET checkpoint_hash=?1,checkpoint_json=?2 WHERE checkpoint_index=?3", params![new_hash, json, index]).map_err(db_error)?;
        upsert_anchor(&transaction, checkpoint.bitcoin_anchor.as_ref())?;
        transaction.commit().map_err(db_error)
    }

    pub fn replace_checkpoint_by_hash(
        &self,
        target_hash: &str,
        checkpoint: &TransparencyCheckpoint,
    ) -> Result<()> {
        if !super::verify_checkpoint(checkpoint)? {
            return Err(TransparencyError::InvalidCheckpointSignature.into());
        }
        let mut connection = self.connection()?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_error)?;
        let row: Option<i64> = transaction
            .query_row(
                "SELECT checkpoint_index FROM checkpoints WHERE checkpoint_hash=?1",
                params![target_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_error)?;
        let index = row.ok_or_else(|| {
            TransparencyError::CorruptCheckpointChain(format!(
                "checkpoint with hash {target_hash} not found to replace"
            ))
        })?;
        let new_hash = checkpoint.checkpoint_hash()?;
        if new_hash != target_hash {
            return Err(TransparencyError::CorruptCheckpointChain(
                "replacement may only change the Bitcoin receipt and signature".into(),
            )
            .into());
        }
        let stored_json: String = transaction
            .query_row(
                "SELECT checkpoint_json FROM checkpoints WHERE checkpoint_index=?1",
                params![index],
                |r| r.get(0),
            )
            .map_err(db_error)?;
        let stored: TransparencyCheckpoint = serde_json::from_str(&stored_json)?;
        validate_replacement_anchor(target_hash, &stored, checkpoint)?;

        // Validate the candidate log to ensure full replay and Catena integrity before committing
        let mut candidate = self.load_log_from_connection(&transaction)?;
        candidate.replace_checkpoint_by_hash_in_memory(target_hash, checkpoint.clone())?;
        candidate.verify_checkpoint_chain_integrity()?;

        let json = serde_json::to_string(checkpoint)?;
        transaction
            .execute(
                "UPDATE checkpoints SET checkpoint_hash=?1,checkpoint_json=?2 WHERE checkpoint_index=?3",
                params![new_hash, json, index],
            )
            .map_err(db_error)?;
        upsert_anchor(&transaction, checkpoint.bitcoin_anchor.as_ref())?;
        transaction.commit().map_err(db_error)
    }
}

fn validate_replacement_anchor(
    target_hash: &str,
    stored: &TransparencyCheckpoint,
    replacement: &TransparencyCheckpoint,
) -> Result<()> {
    match (&stored.bitcoin_anchor, &replacement.bitcoin_anchor) {
        (Some(_), None) => {
            return Err(TransparencyError::CorruptCheckpointChain(
                "replacement may not remove an existing Bitcoin anchor".into(),
            )
            .into());
        }
        (Some(old), Some(new)) => {
            if old.txid != new.txid {
                return Err(TransparencyError::CorruptCheckpointChain(
                    "checkpoint already carries a different Bitcoin anchor".into(),
                )
                .into());
            }
            if old.network != new.network
                || old.commitment != new.commitment
                || old.chain_index != new.chain_index
                || old.prev_txid != new.prev_txid
                || old.prev_vout != new.prev_vout
                || old.continuation_vout != new.continuation_vout
            {
                return Err(TransparencyError::CorruptCheckpointChain(
                    "replacement anchor may not alter immutable chain metadata".into(),
                )
                .into());
            }
        }
        _ => {}
    }
    if let Some(anchor) = &replacement.bitcoin_anchor {
        let expected = match anchor.chain_index {
            Some(idx) => super::catena_commitment(target_hash, idx),
            None => super::anchor_commitment(target_hash),
        }
        .map_err(|e| TransparencyError::CorruptCheckpointChain(e.to_string()))?;
        if anchor.network != crate::BitcoinNetwork::Regtest || anchor.commitment != expected {
            return Err(TransparencyError::CorruptCheckpointChain(
                "replacement anchor commitment or network mismatch".into(),
            )
            .into());
        }
        if anchor.chain_index.is_some()
            && anchor.continuation_vout != Some(super::CATENA_CONTINUATION_VOUT)
        {
            return Err(TransparencyError::CorruptCheckpointChain(format!(
                "replacement Catena anchor continuation_vout is {:?}, expected Some({})",
                anchor.continuation_vout,
                super::CATENA_CONTINUATION_VOUT
            ))
            .into());
        }
    }
    Ok(())
}

fn upsert_anchor(
    transaction: &rusqlite::Transaction,
    anchor: Option<&super::BitcoinAnchor>,
) -> Result<()> {
    let Some(anchor) = anchor else {
        return Ok(());
    };
    transaction
        .execute(
            "INSERT OR REPLACE INTO anchors(txid,anchor_json) VALUES (?1,?2)",
            params![anchor.txid.as_str(), serde_json::to_string(anchor)?],
        )
        .map_err(db_error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_identity_keypair, generate_nonce, sign_profile};
    use crate::transparency::{profile_hash, NameAction};
    use crate::PaymentProfile;

    fn make_signed_profile(
        alias: &str,
        identity_pubkey: &str,
        secret: &secp256k1::SecretKey,
        sequence: u64,
        updated_at: i64,
    ) -> SignedPaymentProfile {
        sign_profile(
            PaymentProfile {
                sequence: Some(sequence),
                alias: alias.to_string(),
                identity_pubkey: identity_pubkey.to_string(),
                methods: vec![],
                updated_at,
                expires_at: Some(updated_at + 30 * 86_400),
                preferences: vec![],
                nonce: Some(generate_nonce()),
                rotation: None,
                method_verifications: vec![],
                hybrid_pubkey: None,
                pqc_required: false,
                revoked: false,
                recovery_policy: None,
                recovery: None,
            },
            secret,
        )
        .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn make_event_and_checkpoint(
        store: &TransactionalTransparencyStore,
        operator: &secp256k1::SecretKey,
        secret: &secp256k1::SecretKey,
        signed: &SignedPaymentProfile,
        action: NameAction,
        sequence: u64,
        previous_event_hash: Option<String>,
        created_at: i64,
    ) -> (NameEvent, TransparencyCheckpoint) {
        let mut event = NameEvent {
            version: 1,
            identifier_hash: identifier_hash(&signed.profile.alias),
            action,
            identity_pubkey: signed.profile.identity_pubkey.clone(),
            profile_hash: profile_hash(signed).unwrap(),
            sequence,
            previous_event_hash,
            created_at,
            identifier_attestation_hash: None,
            removed_method_hashes: vec![],
            rotation: None,
            recovery_policy: None,
            recovery: None,
            owner_signature: String::new(),
        };
        event.sign(secret).unwrap();
        let log = store.load_log().unwrap();
        let candidate = log.prepare_append(event.clone(), signed).unwrap();
        let checkpoint = candidate.prepare_checkpoint(operator).unwrap();
        (event, checkpoint)
    }

    #[test]
    fn commit_local_profile_update_writes_journal_atomically_and_rejects_overlap_or_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let store = TransactionalTransparencyStore::open(dir.path()).unwrap();
        let operator = generate_identity_keypair();
        let owner = generate_identity_keypair();
        let owner_pub = hex::encode(owner.public_key.serialize());
        let other = generate_identity_keypair();
        let other_pub = hex::encode(other.public_key.serialize());
        let now = chrono::Utc::now().timestamp();

        let first = make_signed_profile("alice@example.com", &owner_pub, &owner.secret_key, 0, now);
        let (event0, cp0) = make_event_and_checkpoint(
            &store,
            &operator.secret_key,
            &owner.secret_key,
            &first,
            NameAction::Register,
            0,
            None,
            now,
        );
        let before0 = serde_json::json!({
            "alias": "alice@example.com",
            "identity_pubkey": owner_pub,
        })
        .to_string();
        let after0 = serde_json::json!({
            "alias": "alice@example.com",
            "identity_pubkey": owner_pub,
            "updated_at": now,
        })
        .to_string();

        // Mismatched predecessor identity rolls back the entire transaction.
        let wrong_before = serde_json::json!({
            "alias": "alice@example.com",
            "identity_pubkey": other_pub,
        })
        .to_string();
        assert!(store
            .commit_local_profile_update(&first, &event0, &cp0, None, &after0, &wrong_before,)
            .is_err());
        assert!(store.profile("alice@example.com").unwrap().is_none());
        assert!(store.registration_wallet().unwrap().is_none());
        assert!(store.load_log().unwrap().events().is_empty());

        // Valid commit writes profile, event, checkpoint, and registration_wallet atomically.
        store
            .commit_local_profile_update(&first, &event0, &cp0, None, &after0, &before0)
            .unwrap();
        let journal = store.registration_wallet().unwrap().unwrap();
        assert_eq!(journal.wallet_json, after0);
        assert_eq!(journal.predecessor_json.as_deref(), Some(before0.as_str()));
        assert_eq!(
            serde_json::to_value(&journal.profile).unwrap(),
            serde_json::to_value(&first).unwrap()
        );

        // Second local commit while journal row is still occupied must fail and roll back.
        let second = make_signed_profile(
            "alice@example.com",
            &owner_pub,
            &owner.secret_key,
            1,
            now + 1,
        );
        let (event1, cp1) = make_event_and_checkpoint(
            &store,
            &operator.secret_key,
            &owner.secret_key,
            &second,
            NameAction::UpdateProfile,
            1,
            Some(event0.event_hash().unwrap()),
            now + 1,
        );
        let after1 = serde_json::json!({
            "alias": "alice@example.com",
            "identity_pubkey": owner_pub,
            "updated_at": now + 1,
        })
        .to_string();
        assert!(store
            .commit_local_profile_update(&second, &event1, &cp1, None, &after1, &after0,)
            .is_err());
        assert_eq!(
            store
                .profile("alice@example.com")
                .unwrap()
                .unwrap()
                .profile
                .sequence,
            Some(0)
        );
        assert_eq!(store.load_log().unwrap().events().len(), 1);
        assert_eq!(
            store.registration_wallet().unwrap().unwrap().wallet_json,
            after0
        );
    }
}
