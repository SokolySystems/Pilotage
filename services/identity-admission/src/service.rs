//! Integrated identity admission service combining OIDC verification,
//! deny-by-default capability minting, step-up verification, and audit logging.

use pilotage_authority::{AuthzAuditLog, AuthzAuditRecord, AuthzEventKind};
use pilotage_protocol::{SignedCapabilityToken, StepUpApprovalProof};

use crate::mapper::{AdmissionError, AdmissionPolicyMapper};
use crate::oidc::OidcTokenVerifier;
use crate::step_up::{HighRiskAction, StepUpVerifier, StepUpVerifyError};

/// Orchestrates token exchange and step-up verification with a hash-chained
/// [`AuthzAuditLog`].
pub struct IdentityAdmissionService<V: OidcTokenVerifier> {
    verifier: V,
    mapper: AdmissionPolicyMapper,
    signing_key: [u8; 32],
    step_up: StepUpVerifier,
    audit_log: AuthzAuditLog,
}

impl<V: OidcTokenVerifier> IdentityAdmissionService<V> {
    /// Creates a new admission service.
    #[must_use]
    pub fn new(
        verifier: V,
        mapper: AdmissionPolicyMapper,
        signing_key: [u8; 32],
        step_up: StepUpVerifier,
    ) -> Self {
        Self {
            verifier,
            mapper,
            signing_key,
            step_up,
            audit_log: AuthzAuditLog::new(),
        }
    }

    /// Verifies `id_token`, maps claims through the deny-by-default policy,
    /// signs a short-lived capability token, and records an audit entry.
    ///
    /// # Errors
    ///
    /// Returns [`AdmissionError`] if verification, policy matching, or signing
    /// fails.
    pub fn admit(
        &mut self,
        id_token: &str,
        token_id: impl Into<String>,
        now_unix_ms: u64,
    ) -> Result<SignedCapabilityToken, AdmissionError> {
        let token_id = token_id.into();
        let identity = match self.verifier.verify_id_token(id_token, now_unix_ms) {
            Ok(identity) => identity,
            Err(err) => {
                self.audit_log.record(AuthzAuditRecord {
                    timestamp_unix_ms: now_unix_ms,
                    event: AuthzEventKind::AdmissionDenied,
                    principal_sub: "anonymous".to_owned(),
                    org_or_faction: String::new(),
                    token_id: None,
                    vehicle: None,
                    scope: None,
                    action_digest: None,
                    reason: err.to_string(),
                });
                return Err(AdmissionError::Oidc(err));
            }
        };

        match self
            .mapper
            .mint_token(&identity, token_id.clone(), &self.signing_key, now_unix_ms)
        {
            Ok(token) => {
                let claims = token.claims();
                self.audit_log.record(AuthzAuditRecord {
                    timestamp_unix_ms: now_unix_ms,
                    event: AuthzEventKind::AdmissionAllowed,
                    principal_sub: claims.sub.clone(),
                    org_or_faction: claims.org_or_faction.clone(),
                    token_id: Some(claims.token_id.clone()),
                    vehicle: None,
                    scope: None,
                    action_digest: Some(token.token_digest()),
                    reason: "capability token issued".to_owned(),
                });
                Ok(token)
            }
            Err(err) => {
                self.audit_log.record(AuthzAuditRecord {
                    timestamp_unix_ms: now_unix_ms,
                    event: AuthzEventKind::AdmissionDenied,
                    principal_sub: identity.sub,
                    org_or_faction: identity.org_or_faction,
                    token_id: Some(token_id),
                    vehicle: None,
                    scope: None,
                    action_digest: None,
                    reason: err.to_string(),
                });
                Err(err)
            }
        }
    }

    /// Verifies a step-up approval assertion for `action` and records an
    /// audit entry.
    ///
    /// # Errors
    ///
    /// Returns [`StepUpVerifyError`] if the credential is unknown or the proof
    /// fails verification.
    pub fn verify_step_up(
        &mut self,
        proof: &StepUpApprovalProof,
        action: &HighRiskAction,
        expected_sub: &str,
        expected_org: &str,
        expected_challenge: &[u8; 32],
        now_unix_ms: u64,
    ) -> Result<[u8; 32], StepUpVerifyError> {
        match self.step_up.verify_for_action(
            proof,
            action,
            expected_sub,
            expected_challenge,
            now_unix_ms,
        ) {
            Ok(digest) => {
                self.audit_log.record(AuthzAuditRecord {
                    timestamp_unix_ms: now_unix_ms,
                    event: AuthzEventKind::StepUpVerified,
                    principal_sub: expected_sub.to_owned(),
                    org_or_faction: expected_org.to_owned(),
                    token_id: None,
                    vehicle: action.vehicle(),
                    scope: action.scope(),
                    action_digest: Some(digest),
                    reason: "step-up assertion verified".to_owned(),
                });
                Ok(digest)
            }
            Err(err) => {
                self.audit_log.record(AuthzAuditRecord {
                    timestamp_unix_ms: now_unix_ms,
                    event: AuthzEventKind::StepUpDenied,
                    principal_sub: expected_sub.to_owned(),
                    org_or_faction: expected_org.to_owned(),
                    token_id: None,
                    vehicle: action.vehicle(),
                    scope: action.scope(),
                    action_digest: Some(action.action_digest()),
                    reason: err.to_string(),
                });
                Err(err)
            }
        }
    }

    /// Borrows the append-only authorization audit log.
    #[must_use]
    pub const fn audit_log(&self) -> &AuthzAuditLog {
        &self.audit_log
    }
}
