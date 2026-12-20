//! Optional identity admission service core for Pilotage.
//!
//! This crate maps verified passkey/OIDC identities to short-lived Ed25519
//! [`pilotage_protocol::SignedCapabilityToken`]s using a deny-by-default
//! policy. It also verifies [`pilotage_protocol::StepUpApprovalProof`]
//! assertions for high-risk actions and appends each decision to a
//! hash-chained [`pilotage_authority::AuthzAuditLog`].

mod mapper;
mod oidc;
mod service;
mod step_up;

#[cfg(test)]
mod tests;

pub use mapper::{AdmissionError, AdmissionPolicyMapper, RolePolicyRule};
pub use oidc::{
    DeterministicTestVerifier, JwkAlgorithm, OidcError, OidcTokenVerifier, RauthyConfig,
    VerifiedIdentity,
};
pub use service::IdentityAdmissionService;
pub use step_up::{HighRiskAction, StepUpVerifier, StepUpVerifyError};
