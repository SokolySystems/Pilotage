//! Step-up approval proof binding a WebAuthn/FIDO2 assertion digest to a
//! specific high-risk action, principal, challenge, and timestamp.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

/// Domain separation prefix for [`StepUpApprovalProof::binding_digest`].
const STEP_UP_DIGEST_DOMAIN: &[u8] = b"pilotage.step-up-approval.v1\0";

/// Assertion proof confirming that a human principal approved one concrete
/// action through a passkey/FIDO2 step-up ceremony.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpApprovalProof {
    /// Subject identifier of the approving principal.
    pub principal_sub: String,
    /// Authenticator credential identifier used for the assertion.
    pub credential_id: String,
    /// SHA-256 digest of the exact action being approved.
    pub action_digest: [u8; 32],
    /// Single-use server-issued challenge bound to this ceremony.
    pub challenge: [u8; 32],
    /// Raw assertion signature bytes (64 bytes for Ed25519 assertions).
    pub signature: Vec<u8>,
    /// Assertion timestamp in Unix epoch milliseconds.
    pub timestamp_unix_ms: u64,
}

/// Errors returned when validating a [`StepUpApprovalProof`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StepUpError {
    /// A required string field was empty or whitespace-only.
    #[error("step-up proof field {0} must not be empty")]
    EmptyField(&'static str),
    /// The proof principal did not match the expected principal.
    #[error("step-up proof principal does not match expected principal")]
    PrincipalMismatch,
    /// The proof action digest did not match the requested action.
    #[error("step-up proof action digest does not match")]
    ActionDigestMismatch,
    /// The proof challenge did not match the issued challenge.
    #[error("step-up proof challenge does not match")]
    ChallengeMismatch,
    /// The assertion timestamp is in the future relative to `now_unix_ms`.
    #[error("step-up proof timestamp {timestamp_unix_ms} is in the future (now {now_unix_ms})")]
    FutureTimestamp {
        /// Proof timestamp in Unix milliseconds.
        timestamp_unix_ms: u64,
        /// Verification timestamp in Unix milliseconds.
        now_unix_ms: u64,
    },
    /// The assertion is older than `max_age_ms`.
    #[error("step-up proof is stale (age {age_ms} ms exceeds {max_age_ms} ms)")]
    StaleProof {
        /// Observed proof age in milliseconds.
        age_ms: u64,
        /// Maximum allowed proof age in milliseconds.
        max_age_ms: u64,
    },
    /// The proof signature bytes are empty.
    #[error("step-up proof signature must not be empty")]
    MissingSignature,
    /// The Ed25519 public key bytes are invalid.
    #[error("invalid Ed25519 public key for step-up verification")]
    InvalidPublicKey,
    /// The signature length or value did not pass Ed25519 verification.
    #[error("step-up proof signature verification failed")]
    InvalidSignature,
}

impl StepUpApprovalProof {
    /// Computes the canonical SHA-256 digest binding principal, credential,
    /// action digest, challenge, and timestamp.
    #[must_use]
    pub fn binding_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(STEP_UP_DIGEST_DOMAIN);
        hash_len_prefixed(&mut hasher, self.principal_sub.as_bytes());
        hash_len_prefixed(&mut hasher, self.credential_id.as_bytes());
        hasher.update(self.action_digest);
        hasher.update(self.challenge);
        hasher.update(self.timestamp_unix_ms.to_be_bytes());
        hasher.finalize().into()
    }

    /// Signs a proof binding using an Ed25519 32-byte seed key (for tests and
    /// Ed25519-backed software authenticators).
    #[must_use]
    pub fn sign_ed25519(
        principal_sub: impl Into<String>,
        credential_id: impl Into<String>,
        action_digest: [u8; 32],
        challenge: [u8; 32],
        timestamp_unix_ms: u64,
        signing_key_bytes: &[u8; 32],
    ) -> Self {
        let mut proof = Self {
            principal_sub: principal_sub.into(),
            credential_id: credential_id.into(),
            action_digest,
            challenge,
            signature: Vec::new(),
            timestamp_unix_ms,
        };
        let digest = proof.binding_digest();
        let signing_key = SigningKey::from_bytes(signing_key_bytes);
        proof.signature = signing_key.sign(&digest).to_bytes().to_vec();
        proof
    }

    /// Verifies principal, action digest, challenge, freshness, and presence
    /// of a signature, returning [`Self::binding_digest`] on success.
    ///
    /// # Errors
    ///
    /// Returns [`StepUpError`] if any binding check fails.
    pub fn verify_binding(
        &self,
        expected_sub: &str,
        expected_action_digest: &[u8; 32],
        expected_challenge: &[u8; 32],
        now_unix_ms: u64,
        max_age_ms: u64,
    ) -> Result<[u8; 32], StepUpError> {
        if self.principal_sub.trim().is_empty() {
            return Err(StepUpError::EmptyField("principal_sub"));
        }
        if self.credential_id.trim().is_empty() {
            return Err(StepUpError::EmptyField("credential_id"));
        }
        if self.principal_sub != expected_sub {
            return Err(StepUpError::PrincipalMismatch);
        }
        if !bool::from(self.action_digest.ct_eq(expected_action_digest)) {
            return Err(StepUpError::ActionDigestMismatch);
        }
        if !bool::from(self.challenge.ct_eq(expected_challenge)) {
            return Err(StepUpError::ChallengeMismatch);
        }
        if self.timestamp_unix_ms > now_unix_ms {
            return Err(StepUpError::FutureTimestamp {
                timestamp_unix_ms: self.timestamp_unix_ms,
                now_unix_ms,
            });
        }
        let age_ms = now_unix_ms.saturating_sub(self.timestamp_unix_ms);
        if age_ms > max_age_ms {
            return Err(StepUpError::StaleProof { age_ms, max_age_ms });
        }
        if self.signature.is_empty() {
            return Err(StepUpError::MissingSignature);
        }
        Ok(self.binding_digest())
    }

    /// Runs [`Self::verify_binding`] and verifies the assertion signature
    /// strictly against an Ed25519 public key.
    ///
    /// # Errors
    ///
    /// Returns [`StepUpError`] when binding or cryptographic verification fails.
    pub fn verify_ed25519_assertion(
        &self,
        public_key_bytes: &[u8; 32],
        expected_sub: &str,
        expected_action_digest: &[u8; 32],
        expected_challenge: &[u8; 32],
        now_unix_ms: u64,
        max_age_ms: u64,
    ) -> Result<[u8; 32], StepUpError> {
        let digest = self.verify_binding(
            expected_sub,
            expected_action_digest,
            expected_challenge,
            now_unix_ms,
            max_age_ms,
        )?;
        let sig_array: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| StepUpError::InvalidSignature)?;
        let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
            .map_err(|_| StepUpError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&sig_array);
        verifying_key
            .verify_strict(&digest, &signature)
            .map_err(|_| StepUpError::InvalidSignature)?;
        Ok(digest)
    }
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests;
