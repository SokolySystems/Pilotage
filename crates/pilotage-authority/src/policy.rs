//! Deny-by-default authorization policy for capability claims.

use pilotage_protocol::{AuthorityClass, CapabilityClaims, ScopeId, VehicleId};

/// Outcome of an authorization policy check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzDecision {
    /// The request is explicitly permitted by the token and policy.
    Allowed,
    /// The request is denied for the reported reason.
    Denied(AuthzDenialReason),
}

impl AuthzDecision {
    /// Returns `true` only when the decision is [`Self::Allowed`].
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// Specific reason a capability authorization check failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthzDenialReason {
    /// The token is not yet valid at the evaluation timestamp.
    #[error("capability token is not yet valid")]
    TokenNotYetValid,
    /// The token has expired at the evaluation timestamp.
    #[error("capability token has expired")]
    TokenExpired,
    /// The token's organization or faction does not match the host policy.
    #[error("organization mismatch: expected {expected}, found {actual}")]
    OrgMismatch {
        /// Organization required by the policy.
        expected: String,
        /// Organization carried by the token.
        actual: String,
    },
    /// The token does not grant access to the requested vehicle.
    #[error("vehicle {0:?} is not allowed by capability claims")]
    VehicleNotAllowed(VehicleId),
    /// The token does not grant access to the requested scope.
    #[error("scope {} is not allowed by capability claims", .0.as_str())]
    ScopeNotAllowed(ScopeId),
    /// The token does not permit mission or release approvals.
    #[error("approval is not permitted by capability claims")]
    ApprovalNotAllowed,
    /// The token's authority class does not satisfy the minimum required class.
    #[error("authority class {actual:?} does not satisfy required {required:?}")]
    InsufficientAuthorityClass {
        /// Minimum authority class required by policy.
        required: AuthorityClass,
        /// Authority class held by the principal.
        actual: AuthorityClass,
    },
}

/// Deny-by-default admission and operation policy evaluated against
/// [`CapabilityClaims`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionPolicy {
    /// Optional organization or faction that every admitted token must match.
    pub required_org: Option<String>,
    /// Minimum authority class required for emergency override operations.
    pub override_min_class: AuthorityClass,
}

impl Default for AdmissionPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl AdmissionPolicy {
    /// Creates a deny-by-default policy requiring at least
    /// [`AuthorityClass::Supervisor`] for emergency overrides.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            required_org: None,
            override_min_class: AuthorityClass::Supervisor,
        }
    }

    /// Restricts admission to tokens belonging to `org`.
    #[must_use]
    pub fn with_required_org(mut self, org: impl Into<String>) -> Self {
        self.required_org = Some(org.into());
        self
    }

    /// Sets the minimum authority class required for emergency overrides.
    #[must_use]
    pub const fn with_override_min_class(mut self, min_class: AuthorityClass) -> Self {
        self.override_min_class = min_class;
        self
    }

    /// Checks whether `claims` is within its validity window at `now_unix_ms`.
    #[must_use]
    pub const fn check_token_window(
        &self,
        claims: &CapabilityClaims,
        now_unix_ms: u64,
    ) -> AuthzDecision {
        if claims.is_not_yet_valid_at(now_unix_ms) {
            return AuthzDecision::Denied(AuthzDenialReason::TokenNotYetValid);
        }
        if claims.is_expired_at(now_unix_ms) {
            return AuthzDecision::Denied(AuthzDenialReason::TokenExpired);
        }
        AuthzDecision::Allowed
    }

    /// Checks whether `claims.org_or_faction` matches `self.required_org`.
    #[must_use]
    pub fn check_org(&self, claims: &CapabilityClaims) -> AuthzDecision {
        if let Some(expected) = &self.required_org
            && &claims.org_or_faction != expected
        {
            return AuthzDecision::Denied(AuthzDenialReason::OrgMismatch {
                expected: expected.clone(),
                actual: claims.org_or_faction.clone(),
            });
        }
        AuthzDecision::Allowed
    }

    /// Checks whether `claims` may access `vehicle` at `now_unix_ms`.
    #[must_use]
    pub fn check_vehicle(
        &self,
        claims: &CapabilityClaims,
        vehicle: VehicleId,
        now_unix_ms: u64,
    ) -> AuthzDecision {
        let window = self.check_token_window(claims, now_unix_ms);
        if !window.is_allowed() {
            return window;
        }
        let org = self.check_org(claims);
        if !org.is_allowed() {
            return org;
        }
        if !claims.allows_vehicle(vehicle) {
            return AuthzDecision::Denied(AuthzDenialReason::VehicleNotAllowed(vehicle));
        }
        AuthzDecision::Allowed
    }

    /// Checks whether `claims` may lease or command `(vehicle, scope)` at
    /// `now_unix_ms`.
    #[must_use]
    pub fn check_scope(
        &self,
        claims: &CapabilityClaims,
        vehicle: VehicleId,
        scope: &ScopeId,
        now_unix_ms: u64,
    ) -> AuthzDecision {
        let vehicle_check = self.check_vehicle(claims, vehicle, now_unix_ms);
        if !vehicle_check.is_allowed() {
            return vehicle_check;
        }
        if !claims.allows_scope(scope) {
            return AuthzDecision::Denied(AuthzDenialReason::ScopeNotAllowed(scope.clone()));
        }
        AuthzDecision::Allowed
    }

    /// Checks whether `claims` may approve mission proposals or high-risk
    /// releases at `now_unix_ms`.
    #[must_use]
    pub fn check_approval(&self, claims: &CapabilityClaims, now_unix_ms: u64) -> AuthzDecision {
        let window = self.check_token_window(claims, now_unix_ms);
        if !window.is_allowed() {
            return window;
        }
        let org = self.check_org(claims);
        if !org.is_allowed() {
            return org;
        }
        if !claims.allows_approval() {
            return AuthzDecision::Denied(AuthzDenialReason::ApprovalNotAllowed);
        }
        AuthzDecision::Allowed
    }

    /// Checks whether `claims` may perform an emergency override on
    /// `(vehicle, scope)` at `now_unix_ms`.
    #[must_use]
    pub fn check_override(
        &self,
        claims: &CapabilityClaims,
        vehicle: VehicleId,
        scope: &ScopeId,
        now_unix_ms: u64,
    ) -> AuthzDecision {
        let scope_check = self.check_scope(claims, vehicle, scope, now_unix_ms);
        if !scope_check.is_allowed() {
            return scope_check;
        }
        if !claims
            .authority_class
            .satisfies_human_min(self.override_min_class)
        {
            return AuthzDecision::Denied(AuthzDenialReason::InsufficientAuthorityClass {
                required: self.override_min_class,
                actual: claims.authority_class,
            });
        }
        AuthzDecision::Allowed
    }
}

#[cfg(test)]
mod tests;
