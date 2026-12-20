//! Step-up approval verifier for high-risk actions.

use std::collections::BTreeMap;

use pilotage_protocol::{ScopeId, StepUpApprovalProof, StepUpError, VehicleId};
use sha2::{Digest as _, Sha256};

/// Domain separation prefix for high-risk action digests.
const ACTION_DIGEST_DOMAIN: &[u8] = b"pilotage.high-risk-action.v1\0";

/// High-risk operations that require a fresh passkey step-up assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HighRiskAction {
    /// Approval of a sealed mission proposal digest.
    MissionApproval {
        /// SHA-256 digest of the sealed mission proposal record.
        proposal_digest: [u8; 32],
    },
    /// Emergency override seizing control authority for a `(vehicle, scope)`.
    EmergencyOverride {
        /// Target vehicle identifier.
        vehicle: VehicleId,
        /// Target control scope.
        scope: ScopeId,
        /// Recorded reason for the override.
        reason: String,
    },
    /// Release of a rules-of-engagement or consent-queue decision.
    RoeConsentRelease {
        /// Identifier of the consent/ROE release.
        release_id: String,
        /// SHA-256 digest of the consent payload.
        consent_digest: [u8; 32],
    },
}

impl HighRiskAction {
    /// Computes the canonical SHA-256 digest bound into a
    /// [`StepUpApprovalProof`].
    #[must_use]
    pub fn action_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(ACTION_DIGEST_DOMAIN);
        match self {
            Self::MissionApproval { proposal_digest } => {
                hash_len_prefixed(&mut hasher, b"mission_approval");
                hasher.update(proposal_digest);
            }
            Self::EmergencyOverride {
                vehicle,
                scope,
                reason,
            } => {
                hash_len_prefixed(&mut hasher, b"emergency_override");
                hasher.update(vehicle.as_u64().to_be_bytes());
                hash_len_prefixed(&mut hasher, scope.as_str().as_bytes());
                hash_len_prefixed(&mut hasher, reason.as_bytes());
            }
            Self::RoeConsentRelease {
                release_id,
                consent_digest,
            } => {
                hash_len_prefixed(&mut hasher, b"roe_consent_release");
                hash_len_prefixed(&mut hasher, release_id.as_bytes());
                hasher.update(consent_digest);
            }
        }
        hasher.finalize().into()
    }

    /// Optional vehicle associated with this action.
    #[must_use]
    pub const fn vehicle(&self) -> Option<VehicleId> {
        match self {
            Self::EmergencyOverride { vehicle, .. } => Some(*vehicle),
            _ => None,
        }
    }

    /// Optional scope associated with this action.
    #[must_use]
    pub fn scope(&self) -> Option<ScopeId> {
        match self {
            Self::EmergencyOverride { scope, .. } => Some(scope.clone()),
            _ => None,
        }
    }
}

/// Errors returned by [`StepUpVerifier::verify_for_action`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StepUpVerifyError {
    /// No registered credential matched `(principal_sub, credential_id)`.
    #[error("unknown step-up credential for principal {principal_sub}")]
    UnknownCredential {
        /// Subject identifier presented by the proof.
        principal_sub: String,
    },
    /// Binding or Ed25519 signature verification failed.
    #[error(transparent)]
    Proof(#[from] StepUpError),
}

/// Registry-backed verifier for [`StepUpApprovalProof`] assertions.
#[derive(Debug, Clone)]
pub struct StepUpVerifier {
    credentials: BTreeMap<(String, String), [u8; 32]>,
    max_age_ms: u64,
}

impl StepUpVerifier {
    /// Creates an empty verifier accepting assertions no older than
    /// `max_age_ms`.
    #[must_use]
    pub const fn new(max_age_ms: u64) -> Self {
        Self {
            credentials: BTreeMap::new(),
            max_age_ms,
        }
    }

    /// Registers an Ed25519 public key for `(principal_sub, credential_id)`.
    pub fn register_credential(
        &mut self,
        principal_sub: impl Into<String>,
        credential_id: impl Into<String>,
        public_key: [u8; 32],
    ) {
        self.credentials
            .insert((principal_sub.into(), credential_id.into()), public_key);
    }

    /// Verifies that `proof` binds `expected_sub`, `action`, and
    /// `expected_challenge`, is fresh, and verifies under a registered key.
    ///
    /// # Errors
    ///
    /// Returns [`StepUpVerifyError`] on unknown credential, mismatch,
    /// staleness, or bad signature.
    pub fn verify_for_action(
        &self,
        proof: &StepUpApprovalProof,
        action: &HighRiskAction,
        expected_sub: &str,
        expected_challenge: &[u8; 32],
        now_unix_ms: u64,
    ) -> Result<[u8; 32], StepUpVerifyError> {
        let key = self
            .credentials
            .get(&(expected_sub.to_owned(), proof.credential_id.clone()))
            .ok_or_else(|| StepUpVerifyError::UnknownCredential {
                principal_sub: expected_sub.to_owned(),
            })?;
        let expected_action_digest = action.action_digest();
        let binding_digest = proof.verify_ed25519_assertion(
            key,
            expected_sub,
            &expected_action_digest,
            expected_challenge,
            now_unix_ms,
            self.max_age_ms,
        )?;
        Ok(binding_digest)
    }
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}
