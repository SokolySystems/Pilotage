//! OIDC / Rauthy token verifier interfaces and test implementation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Supported JWK signature algorithms for OIDC ID tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum JwkAlgorithm {
    /// RFC 8037 EdDSA over Ed25519 (default for Rauthy passkey issuers).
    #[default]
    EdDsa,
}

/// Configuration for a Rauthy OIDC issuer with optional offline JWKS keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RauthyConfig {
    /// Expected OIDC `iss` claim.
    pub issuer: String,
    /// Expected OIDC `aud` claim.
    pub audience: String,
    /// JWKS endpoint URI used by a networked deployment adapter.
    pub jwks_uri: String,
    /// Required signature algorithm.
    pub signing_algorithm: JwkAlgorithm,
    /// Trusted `kid -> Ed25519 public key` snapshot for offline verification.
    pub trusted_ed25519_keys: BTreeMap<String, [u8; 32]>,
}

impl RauthyConfig {
    /// Creates a Rauthy configuration expecting EdDSA tokens.
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        jwks_uri: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            jwks_uri: jwks_uri.into(),
            signing_algorithm: JwkAlgorithm::EdDsa,
            trusted_ed25519_keys: BTreeMap::new(),
        }
    }

    /// Adds a trusted Ed25519 signing key under `kid`.
    #[must_use]
    pub fn with_trusted_key(mut self, kid: impl Into<String>, public_key: [u8; 32]) -> Self {
        self.trusted_ed25519_keys.insert(kid.into(), public_key);
        self
    }
}

/// Identity claims returned by an [`OidcTokenVerifier`] after verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedIdentity {
    /// Subject identifier (`sub`).
    pub sub: String,
    /// Optional operator email address.
    pub email: Option<String>,
    /// Organization or faction claim.
    pub org_or_faction: String,
    /// Assigned roles used by the deny-by-default policy mapper.
    pub roles: Vec<String>,
    /// Authentication Methods Reference values (for example `["hwk", "user"]`).
    pub amr: Vec<String>,
    /// Token issuance time in Unix epoch milliseconds.
    pub issued_at_unix_ms: u64,
    /// Token expiry time in Unix epoch milliseconds.
    pub expires_at_unix_ms: u64,
}

impl VerifiedIdentity {
    /// Returns `true` when `amr` indicates a passkey or FIDO2 authenticator.
    #[must_use]
    pub fn has_passkey_amr(&self) -> bool {
        self.amr.iter().any(|method| {
            matches!(
                method.to_ascii_lowercase().as_str(),
                "hwk" | "webauthn" | "fido2" | "passkey"
            )
        })
    }
}

/// Errors produced when verifying an OIDC identity token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcError {
    /// The presented token string is malformed.
    #[error("OIDC token format is invalid")]
    InvalidFormat,
    /// No trusted key matched the token key identifier.
    #[error("OIDC token key id {0} is not trusted")]
    UnknownKeyId(String),
    /// The token signature did not verify.
    #[error("OIDC token signature verification failed")]
    InvalidSignature,
    /// The token issuer did not match configuration.
    #[error("OIDC token issuer mismatch")]
    IssuerMismatch,
    /// The token audience did not match configuration.
    #[error("OIDC token audience mismatch")]
    AudienceMismatch,
    /// The token is not yet valid at the verification time.
    #[error("OIDC token is not yet valid")]
    NotYetValid,
    /// The token has expired at the verification time.
    #[error("OIDC token has expired")]
    Expired,
    /// No known identity matched the presented token.
    #[error("OIDC token was not recognized")]
    TokenNotFound,
}

/// Pluggable sans-IO verifier for OIDC identity tokens.
pub trait OidcTokenVerifier {
    /// Verifies `id_token` at `now_unix_ms` and returns the verified identity.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError`] when the token is invalid, untrusted, or expired.
    fn verify_id_token(
        &self,
        id_token: &str,
        now_unix_ms: u64,
    ) -> Result<VerifiedIdentity, OidcError>;
}

/// Deterministic in-memory verifier for tests and local harnesses.
#[derive(Debug, Default, Clone)]
pub struct DeterministicTestVerifier {
    tokens: BTreeMap<String, VerifiedIdentity>,
}

impl DeterministicTestVerifier {
    /// Creates an empty deterministic verifier.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an exact token string and its verified identity.
    pub fn register_token(&mut self, id_token: impl Into<String>, identity: VerifiedIdentity) {
        self.tokens.insert(id_token.into(), identity);
    }
}

impl OidcTokenVerifier for DeterministicTestVerifier {
    fn verify_id_token(
        &self,
        id_token: &str,
        now_unix_ms: u64,
    ) -> Result<VerifiedIdentity, OidcError> {
        let identity = self.tokens.get(id_token).ok_or(OidcError::TokenNotFound)?;
        if now_unix_ms < identity.issued_at_unix_ms {
            return Err(OidcError::NotYetValid);
        }
        if now_unix_ms >= identity.expires_at_unix_ms {
            return Err(OidcError::Expired);
        }
        Ok(identity.clone())
    }
}
