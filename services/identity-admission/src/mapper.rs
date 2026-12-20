//! Deny-by-default mapper from verified identities to signed capability tokens.

use std::collections::BTreeSet;

use pilotage_protocol::{
    AuthorityClass, CapabilityClaims, CapabilityTokenError, ScopeId, SignedCapabilityToken,
    VehicleId,
};
use serde::{Deserialize, Serialize};

use crate::oidc::{OidcError, VerifiedIdentity};

/// One policy grant matching an exact `(org_or_faction, role)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolePolicyRule {
    /// Exact organization or faction that must match.
    pub org_or_faction: String,
    /// Exact role that must be present on the verified identity.
    pub role: String,
    /// Authority class granted by this rule.
    pub authority_class: AuthorityClass,
    /// Explicit vehicles allowed when `all_vehicles` is `false`.
    pub allowed_vehicles: Vec<VehicleId>,
    /// Explicit wildcard granting access to every vehicle.
    pub all_vehicles: bool,
    /// Control scopes allowed by this rule.
    pub allowed_scopes: Vec<ScopeId>,
    /// Whether this rule grants mission approval permission.
    pub may_approve: bool,
    /// Maximum token lifetime in milliseconds for this rule.
    pub max_ttl_ms: u64,
    /// When `true`, the identity must carry a passkey/FIDO2 `amr` value.
    pub require_passkey_amr: bool,
}

/// Errors returned during identity admission and token minting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdmissionError {
    /// OIDC identity verification failed.
    #[error(transparent)]
    Oidc(#[from] OidcError),
    /// No policy rule matched the identity's organization and roles.
    #[error("no admission policy rule matched org {org} and roles")]
    NoMatchingPolicy {
        /// Organization carried by the verified identity.
        org: String,
    },
    /// A matching rule required passkey/WebAuthn authentication.
    #[error("passkey/FIDO2 authentication method is required for this role")]
    PasskeyRequired,
    /// The resulting token lifetime was zero.
    #[error("effective capability token TTL is zero")]
    ZeroTtl,
    /// Signing the capability token failed.
    #[error(transparent)]
    Token(#[from] CapabilityTokenError),
}

/// Deny-by-default policy mapper that converts [`VerifiedIdentity`] values
/// into short-lived [`CapabilityClaims`] and signed tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionPolicyMapper {
    /// Rules checked against each verified identity.
    pub rules: Vec<RolePolicyRule>,
    /// Upper bound on minted token lifetime in milliseconds.
    pub default_ttl_ms: u64,
}

impl AdmissionPolicyMapper {
    /// Creates an empty deny-by-default mapper with the given default TTL.
    #[must_use]
    pub const fn new(default_ttl_ms: u64) -> Self {
        Self {
            rules: Vec::new(),
            default_ttl_ms,
        }
    }

    /// Appends a [`RolePolicyRule`].
    #[must_use]
    pub fn with_rule(mut self, rule: RolePolicyRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Maps `identity` to [`CapabilityClaims`] without granting any access
    /// outside matching rules.
    ///
    /// # Errors
    ///
    /// Returns [`AdmissionError`] if no rule matches, a required passkey AMR
    /// is missing, or the resulting TTL is zero.
    pub fn map_claims(
        &self,
        identity: &VerifiedIdentity,
        token_id: impl Into<String>,
        now_unix_ms: u64,
    ) -> Result<CapabilityClaims, AdmissionError> {
        let matched: Vec<&RolePolicyRule> = self
            .rules
            .iter()
            .filter(|rule| {
                rule.org_or_faction == identity.org_or_faction
                    && identity.roles.iter().any(|r| r == &rule.role)
            })
            .collect();
        if matched.is_empty() {
            return Err(AdmissionError::NoMatchingPolicy {
                org: identity.org_or_faction.clone(),
            });
        }

        if matched.iter().any(|rule| rule.require_passkey_amr) && !identity.has_passkey_amr() {
            return Err(AdmissionError::PasskeyRequired);
        }

        let mut authority_class = AuthorityClass::Automation;
        let mut has_human = false;
        let mut all_vehicles = false;
        let mut allowed_vehicles = BTreeSet::new();
        let mut allowed_scopes = BTreeSet::new();
        let mut may_approve = false;
        let mut ttl_ms = self.default_ttl_ms;

        for rule in matched {
            authority_class = merge_class(authority_class, &mut has_human, rule.authority_class);
            all_vehicles |= rule.all_vehicles;
            allowed_vehicles.extend(rule.allowed_vehicles.iter().copied());
            allowed_scopes.extend(rule.allowed_scopes.iter().cloned());
            may_approve |= rule.may_approve;
            ttl_ms = ttl_ms.min(rule.max_ttl_ms);
        }

        if ttl_ms == 0 {
            return Err(AdmissionError::ZeroTtl);
        }
        let expires_at_unix_ms = now_unix_ms.saturating_add(ttl_ms);
        if expires_at_unix_ms <= now_unix_ms {
            return Err(AdmissionError::ZeroTtl);
        }

        Ok(CapabilityClaims {
            token_id: token_id.into(),
            sub: identity.sub.clone(),
            org_or_faction: identity.org_or_faction.clone(),
            authority_class,
            allowed_vehicles: allowed_vehicles.into_iter().collect(),
            all_vehicles,
            allowed_scopes: allowed_scopes.into_iter().collect(),
            may_approve,
            issued_at_unix_ms: now_unix_ms,
            expires_at_unix_ms,
        })
    }

    /// Maps `identity` and signs a [`SignedCapabilityToken`] using
    /// `signing_key_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`AdmissionError`] if policy mapping or signing fails.
    pub fn mint_token(
        &self,
        identity: &VerifiedIdentity,
        token_id: impl Into<String>,
        signing_key_bytes: &[u8; 32],
        now_unix_ms: u64,
    ) -> Result<SignedCapabilityToken, AdmissionError> {
        let claims = self.map_claims(identity, token_id, now_unix_ms)?;
        Ok(SignedCapabilityToken::sign(claims, signing_key_bytes)?)
    }
}

fn merge_class(
    current: AuthorityClass,
    has_human: &mut bool,
    candidate: AuthorityClass,
) -> AuthorityClass {
    let rank = |class: AuthorityClass| match class {
        AuthorityClass::Automation => 0u8,
        AuthorityClass::Operator => 1u8,
        AuthorityClass::Supervisor => 2u8,
        AuthorityClass::Administrator => 3u8,
    };
    if !matches!(candidate, AuthorityClass::Automation) {
        if !*has_human || rank(candidate) > rank(current) {
            *has_human = true;
            return candidate;
        }
        return current;
    }
    if *has_human { current } else { candidate }
}
