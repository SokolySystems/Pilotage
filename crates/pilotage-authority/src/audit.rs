//! Append-only SHA-256 hash-chained authorization audit log.
//!
//! Each entry hashes its own canonical fields together with the previous
//! entry's digest (`prev_hash`), starting from `[0; 32]`. Calling
//! [`AuthzAuditLog::verify`] detects insertion, deletion, reordering, or any
//! field modification.

use pilotage_protocol::{ScopeId, VehicleId};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Domain separation prefix for every audit entry hash.
const AUDIT_HASH_DOMAIN: &[u8] = b"pilotage.authz-audit.v1\0";

/// Classification of an authorization audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthzEventKind {
    /// Session admission succeeded.
    AdmissionAllowed,
    /// Session admission was refused.
    AdmissionDenied,
    /// Control-scope lease authorization succeeded.
    LeaseAllowed,
    /// Control-scope lease authorization was refused.
    LeaseDenied,
    /// Mission or release approval was authorized.
    ApprovalAllowed,
    /// Mission or release approval was refused.
    ApprovalDenied,
    /// Emergency override was authorized.
    EmergencyOverrideAllowed,
    /// Emergency override was refused.
    EmergencyOverrideDenied,
    /// Step-up assertion verification succeeded.
    StepUpVerified,
    /// Step-up assertion verification failed.
    StepUpDenied,
}

impl AuthzEventKind {
    /// Stable lowercase label hashed into the entry digest.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdmissionAllowed => "admission_allowed",
            Self::AdmissionDenied => "admission_denied",
            Self::LeaseAllowed => "lease_allowed",
            Self::LeaseDenied => "lease_denied",
            Self::ApprovalAllowed => "approval_allowed",
            Self::ApprovalDenied => "approval_denied",
            Self::EmergencyOverrideAllowed => "emergency_override_allowed",
            Self::EmergencyOverrideDenied => "emergency_override_denied",
            Self::StepUpVerified => "step_up_verified",
            Self::StepUpDenied => "step_up_denied",
        }
    }
}

/// Caller-supplied fields for appending one audit entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzAuditRecord {
    /// Event timestamp in Unix epoch milliseconds.
    pub timestamp_unix_ms: u64,
    /// Authorization event category.
    pub event: AuthzEventKind,
    /// Authenticated principal subject (or `"anonymous"` when rejected early).
    pub principal_sub: String,
    /// Organization or faction identifier, empty when unknown.
    pub org_or_faction: String,
    /// Token identifier when a capability token was presented.
    pub token_id: Option<String>,
    /// Target vehicle when applicable.
    pub vehicle: Option<VehicleId>,
    /// Target control scope when applicable.
    pub scope: Option<ScopeId>,
    /// Digest of the protected action or token when applicable.
    pub action_digest: Option<[u8; 32]>,
    /// Human-readable reason string without secrets.
    pub reason: String,
}

/// One immutable entry in an [`AuthzAuditLog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzAuditEntry {
    /// Zero-based sequential index in the chain.
    pub seq: u64,
    /// Event timestamp in Unix epoch milliseconds.
    pub timestamp_unix_ms: u64,
    /// Authorization event category.
    pub event: AuthzEventKind,
    /// Authenticated principal subject (or `"anonymous"` when rejected early).
    pub principal_sub: String,
    /// Organization or faction identifier, empty when unknown.
    pub org_or_faction: String,
    /// Token identifier when a capability token was presented.
    pub token_id: Option<String>,
    /// Target vehicle when applicable.
    pub vehicle: Option<VehicleId>,
    /// Target control scope when applicable.
    pub scope: Option<ScopeId>,
    /// Digest of the protected action or token when applicable.
    pub action_digest: Option<[u8; 32]>,
    /// Human-readable reason string without secrets.
    pub reason: String,
    /// SHA-256 hash of the preceding entry (`[0; 32]` for entry 0).
    pub prev_hash: [u8; 32],
    /// SHA-256 hash of this entry's canonical fields and `prev_hash`.
    pub entry_hash: [u8; 32],
}

impl AuthzAuditEntry {
    /// Recomputes this entry's expected SHA-256 digest.
    #[must_use]
    pub fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(AUDIT_HASH_DOMAIN);
        hasher.update(self.seq.to_be_bytes());
        hasher.update(self.timestamp_unix_ms.to_be_bytes());
        hash_len_prefixed(&mut hasher, self.event.as_str().as_bytes());
        hash_len_prefixed(&mut hasher, self.principal_sub.as_bytes());
        hash_len_prefixed(&mut hasher, self.org_or_faction.as_bytes());
        hash_opt_str(&mut hasher, self.token_id.as_deref());
        hash_opt_u64(&mut hasher, self.vehicle.map(|v| v.as_u64()));
        hash_opt_str(&mut hasher, self.scope.as_ref().map(ScopeId::as_str));
        hash_opt_bytes32(&mut hasher, self.action_digest.as_ref());
        hash_len_prefixed(&mut hasher, self.reason.as_bytes());
        hasher.update(self.prev_hash);
        hasher.finalize().into()
    }
}

/// Integrity failure reported by [`AuthzAuditLog::verify`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditIntegrityError {
    /// An entry's sequence number did not match its position in the log.
    #[error("audit sequence mismatch at index {index}: expected {expected}, found {found}")]
    SequenceMismatch {
        /// Zero-based position in the slice.
        index: usize,
        /// Expected sequence number.
        expected: u64,
        /// Recorded sequence number.
        found: u64,
    },
    /// An entry's `prev_hash` did not match the previous entry's `entry_hash`.
    #[error("audit prev_hash mismatch at index {index}")]
    PrevHashMismatch {
        /// Zero-based position where the chain broke.
        index: usize,
    },
    /// An entry's `entry_hash` did not match its recomputed digest.
    #[error("audit entry_hash mismatch at index {index}")]
    EntryHashMismatch {
        /// Zero-based position whose contents were tampered with.
        index: usize,
    },
}

/// In-memory append-only hash-chained authorization audit log.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthzAuditLog {
    entries: Vec<AuthzAuditEntry>,
}

impl AuthzAuditLog {
    /// Creates an empty audit log.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Appends `record`, links it to the current chain head, and returns the
    /// newly recorded entry.
    pub fn record(&mut self, record: AuthzAuditRecord) -> &AuthzAuditEntry {
        let seq = self.entries.len() as u64;
        let prev_hash = self.head_hash();
        let mut entry = AuthzAuditEntry {
            seq,
            timestamp_unix_ms: record.timestamp_unix_ms,
            event: record.event,
            principal_sub: record.principal_sub,
            org_or_faction: record.org_or_faction,
            token_id: record.token_id,
            vehicle: record.vehicle,
            scope: record.scope,
            action_digest: record.action_digest,
            reason: record.reason,
            prev_hash,
            entry_hash: [0u8; 32],
        };
        entry.entry_hash = entry.compute_hash();
        self.entries.push(entry);
        let last_index = self.entries.len().saturating_sub(1);
        &self.entries[last_index]
    }

    /// Returns all entries in append order.
    #[must_use]
    pub fn entries(&self) -> &[AuthzAuditEntry] {
        &self.entries
    }

    /// Returns the chain head hash (`[0; 32]` when the log is empty).
    #[must_use]
    pub fn head_hash(&self) -> [u8; 32] {
        self.entries.last().map_or([0u8; 32], |e| e.entry_hash)
    }

    /// Returns the number of entries in the log.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the log contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verifies sequence monotonicity, hash-chain linking, and every entry
    /// digest from genesis to head.
    ///
    /// # Errors
    ///
    /// Returns [`AuditIntegrityError`] at the first broken entry.
    pub fn verify(&self) -> Result<(), AuditIntegrityError> {
        let mut expected_prev = [0u8; 32];
        for (index, entry) in self.entries.iter().enumerate() {
            let expected_seq = index as u64;
            if entry.seq != expected_seq {
                return Err(AuditIntegrityError::SequenceMismatch {
                    index,
                    expected: expected_seq,
                    found: entry.seq,
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(AuditIntegrityError::PrevHashMismatch { index });
            }
            if entry.entry_hash != entry.compute_hash() {
                return Err(AuditIntegrityError::EntryHashMismatch { index });
            }
            expected_prev = entry.entry_hash;
        }
        Ok(())
    }

    /// Mutable access for integrity tests only.
    #[cfg(test)]
    pub(crate) fn entries_mut(&mut self) -> &mut Vec<AuthzAuditEntry> {
        &mut self.entries
    }
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn hash_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.update([1u8]);
            hash_len_prefixed(hasher, text.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

fn hash_opt_u64(hasher: &mut Sha256, value: Option<u64>) {
    match value {
        Some(number) => {
            hasher.update([1u8]);
            hasher.update(number.to_be_bytes());
        }
        None => hasher.update([0u8]),
    }
}

fn hash_opt_bytes32(hasher: &mut Sha256, value: Option<&[u8; 32]>) {
    match value {
        Some(bytes) => {
            hasher.update([1u8]);
            hasher.update(bytes);
        }
        None => hasher.update([0u8]),
    }
}

#[cfg(test)]
mod tests;
