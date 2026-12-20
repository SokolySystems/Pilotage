//! Ed25519-signed capability tokens carried inside `ClientHello.join_token`.
//!
//! A token uses the ASCII prefix `cap.v1.` followed by two unpadded base64url
//! segments: JSON-encoded [`CapabilityClaims`] and a 64-byte Ed25519 signature
//! over a domain-separated prefix and the exact payload bytes. Existing 64-hex
//! [`crate::JoinToken`] secrets continue to pass through the same field.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::authority_class::AuthorityClass;
use crate::ids::{ScopeId, VehicleId};

/// Wire prefix identifying a v1 signed capability token in `ClientHello.join_token`.
pub const CAPABILITY_TOKEN_PREFIX: &str = "cap.v1.";

/// Upper bound on an encoded capability token in bytes.
pub const MAX_CAPABILITY_TOKEN_BYTES: usize = 8192;

/// Domain separation prefix included before the payload bytes during signing
/// and verification.
const SIGNING_DOMAIN: &[u8] = b"pilotage.capability-token.v1\0";

/// Domain separation prefix for token digests recorded in audit logs.
const TOKEN_DIGEST_DOMAIN: &[u8] = b"pilotage.capability-token-digest.v1\0";

/// Capability claims carried by a signed admission token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityClaims {
    /// Unique token identifier for audit correlation and revocation tracking.
    pub token_id: String,
    /// Authenticated principal subject identifier (for example an OIDC `sub`).
    pub sub: String,
    /// Organization or faction identifier for multi-tenant isolation.
    pub org_or_faction: String,
    /// Authority class granted to the principal.
    pub authority_class: AuthorityClass,
    /// Vehicles this token grants access to when `all_vehicles` is `false`.
    pub allowed_vehicles: Vec<VehicleId>,
    /// Explicit wildcard granting access to every vehicle.
    pub all_vehicles: bool,
    /// Control scopes this token grants access to.
    pub allowed_scopes: Vec<ScopeId>,
    /// Whether the principal may approve missions and high-risk releases.
    pub may_approve: bool,
    /// Issuance timestamp in Unix epoch milliseconds.
    pub issued_at_unix_ms: u64,
    /// Expiry timestamp in Unix epoch milliseconds (exclusive).
    pub expires_at_unix_ms: u64,
}

impl CapabilityClaims {
    /// Returns `true` when `issued_at_unix_ms < expires_at_unix_ms`.
    #[must_use]
    pub const fn has_valid_window(&self) -> bool {
        self.issued_at_unix_ms < self.expires_at_unix_ms
    }

    /// Returns `true` when `now_unix_ms` is before `issued_at_unix_ms`.
    #[must_use]
    pub const fn is_not_yet_valid_at(&self, now_unix_ms: u64) -> bool {
        now_unix_ms < self.issued_at_unix_ms
    }

    /// Returns `true` when `now_unix_ms` is at or after `expires_at_unix_ms`.
    #[must_use]
    pub const fn is_expired_at(&self, now_unix_ms: u64) -> bool {
        now_unix_ms >= self.expires_at_unix_ms
    }

    /// Returns `true` if this token grants access to `vehicle` (deny by default).
    #[must_use]
    pub fn allows_vehicle(&self, vehicle: VehicleId) -> bool {
        self.all_vehicles || self.allowed_vehicles.contains(&vehicle)
    }

    /// Returns `true` if this token grants access to `scope` (deny by default).
    #[must_use]
    pub fn allows_scope(&self, scope: &ScopeId) -> bool {
        self.allowed_scopes.iter().any(|allowed| allowed == scope)
    }

    /// Returns `true` if this token permits mission approval.
    #[must_use]
    pub const fn allows_approval(&self) -> bool {
        self.may_approve
    }

    fn validate_structure(&self) -> Result<(), CapabilityTokenError> {
        if self.token_id.trim().is_empty() {
            return Err(CapabilityTokenError::EmptyField("token_id"));
        }
        if self.sub.trim().is_empty() {
            return Err(CapabilityTokenError::EmptyField("sub"));
        }
        if self.org_or_faction.trim().is_empty() {
            return Err(CapabilityTokenError::EmptyField("org_or_faction"));
        }
        if !self.has_valid_window() {
            return Err(CapabilityTokenError::InvalidValidityWindow);
        }
        Ok(())
    }
}

/// Errors produced when signing, decoding, or verifying a capability token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityTokenError {
    /// The encoded token exceeded [`MAX_CAPABILITY_TOKEN_BYTES`].
    #[error("capability token exceeds {MAX_CAPABILITY_TOKEN_BYTES} bytes")]
    TooLarge,
    /// The token did not start with [`CAPABILITY_TOKEN_PREFIX`].
    #[error("capability token must start with {CAPABILITY_TOKEN_PREFIX}")]
    MissingPrefix,
    /// The token was not valid UTF-8 or did not contain exactly two segments.
    #[error("capability token format is invalid")]
    MalformedFormat,
    /// One of the base64url segments could not be decoded.
    #[error("capability token contains invalid base64url")]
    InvalidBase64,
    /// The decoded signature was not 64 bytes.
    #[error("capability token signature must be 64 bytes")]
    InvalidSignatureLength,
    /// The supplied Ed25519 public key bytes are invalid.
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,
    /// The Ed25519 signature did not verify over the payload bytes.
    #[error("capability token signature verification failed")]
    InvalidSignature,
    /// The JSON claims payload could not be encoded or decoded.
    #[error("capability token claims JSON is invalid")]
    InvalidClaimsJson,
    /// A required claim field was empty or whitespace-only.
    #[error("capability token field {0} must not be empty")]
    EmptyField(&'static str),
    /// `issued_at_unix_ms` was not strictly less than `expires_at_unix_ms`.
    #[error("capability token validity window is invalid")]
    InvalidValidityWindow,
    /// The token is not yet valid at the verification timestamp.
    #[error("capability token is not yet valid at {now_unix_ms} (issued {issued_at_unix_ms})")]
    NotYetValid {
        /// Token issuance timestamp in Unix milliseconds.
        issued_at_unix_ms: u64,
        /// Verification timestamp in Unix milliseconds.
        now_unix_ms: u64,
    },
    /// The token has expired at the verification timestamp.
    #[error("capability token expired at {expires_at_unix_ms} (now {now_unix_ms})")]
    Expired {
        /// Token expiry timestamp in Unix milliseconds.
        expires_at_unix_ms: u64,
        /// Verification timestamp in Unix milliseconds.
        now_unix_ms: u64,
    },
}

/// Verified or freshly signed Ed25519 capability token.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedCapabilityToken {
    payload_bytes: Vec<u8>,
    signature: [u8; 64],
    claims: CapabilityClaims,
}

impl SignedCapabilityToken {
    /// Returns `true` when `bytes` starts with [`CAPABILITY_TOKEN_PREFIX`].
    #[must_use]
    pub fn is_capability_token_bytes(bytes: &[u8]) -> bool {
        bytes.starts_with(CAPABILITY_TOKEN_PREFIX.as_bytes())
    }

    /// Validates `claims`, serializes them once, and signs with an Ed25519
    /// 32-byte seed key.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityTokenError`] when required claims are empty, the
    /// validity window is invalid, JSON serialization fails, or the encoded
    /// token exceeds [`MAX_CAPABILITY_TOKEN_BYTES`].
    pub fn sign(
        claims: CapabilityClaims,
        signing_key_bytes: &[u8; 32],
    ) -> Result<Self, CapabilityTokenError> {
        claims.validate_structure()?;
        let payload_bytes =
            serde_json::to_vec(&claims).map_err(|_| CapabilityTokenError::InvalidClaimsJson)?;
        let signing_key = SigningKey::from_bytes(signing_key_bytes);
        let message = signing_message(&payload_bytes);
        let signature = signing_key.sign(&message).to_bytes();
        let token = Self {
            payload_bytes,
            signature,
            claims,
        };
        if token.encode().len() > MAX_CAPABILITY_TOKEN_BYTES {
            return Err(CapabilityTokenError::TooLarge);
        }
        Ok(token)
    }

    /// Encodes the token as `cap.v1.<b64url_payload>.<b64url_sig>`.
    #[must_use]
    pub fn encode(&self) -> String {
        let payload = URL_SAFE_NO_PAD.encode(&self.payload_bytes);
        let sig = URL_SAFE_NO_PAD.encode(self.signature);
        format!("{CAPABILITY_TOKEN_PREFIX}{payload}.{sig}")
    }

    /// Encodes the token as UTF-8 bytes for `ClientHello.join_token`.
    #[must_use]
    pub fn encode_bytes(&self) -> Vec<u8> {
        self.encode().into_bytes()
    }

    /// Verifies signature, structure, and validity window against `public_key`
    /// at `now_unix_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityTokenError`] on any format, cryptographic, schema,
    /// or time-window failure.
    pub fn verify(
        encoded: &str,
        public_key_bytes: &[u8; 32],
        now_unix_ms: u64,
    ) -> Result<Self, CapabilityTokenError> {
        if encoded.len() > MAX_CAPABILITY_TOKEN_BYTES {
            return Err(CapabilityTokenError::TooLarge);
        }
        let body = encoded
            .strip_prefix(CAPABILITY_TOKEN_PREFIX)
            .ok_or(CapabilityTokenError::MissingPrefix)?;
        let (payload_b64, sig_b64) = body
            .split_once('.')
            .ok_or(CapabilityTokenError::MalformedFormat)?;
        if sig_b64.contains('.') || payload_b64.is_empty() || sig_b64.is_empty() {
            return Err(CapabilityTokenError::MalformedFormat);
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| CapabilityTokenError::InvalidBase64)?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| CapabilityTokenError::InvalidBase64)?;
        let signature_array: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CapabilityTokenError::InvalidSignatureLength)?;

        let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
            .map_err(|_| CapabilityTokenError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&signature_array);
        let message = signing_message(&payload_bytes);
        verifying_key
            .verify_strict(&message, &signature)
            .map_err(|_| CapabilityTokenError::InvalidSignature)?;

        let claims: CapabilityClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| CapabilityTokenError::InvalidClaimsJson)?;
        claims.validate_structure()?;

        if claims.is_not_yet_valid_at(now_unix_ms) {
            return Err(CapabilityTokenError::NotYetValid {
                issued_at_unix_ms: claims.issued_at_unix_ms,
                now_unix_ms,
            });
        }
        if claims.is_expired_at(now_unix_ms) {
            return Err(CapabilityTokenError::Expired {
                expires_at_unix_ms: claims.expires_at_unix_ms,
                now_unix_ms,
            });
        }

        Ok(Self {
            payload_bytes,
            signature: signature_array,
            claims,
        })
    }

    /// Verifies raw UTF-8 bytes from `ClientHello.join_token`.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityTokenError`] if `bytes` is not valid UTF-8 or fails
    /// [`Self::verify`].
    pub fn verify_bytes(
        bytes: &[u8],
        public_key_bytes: &[u8; 32],
        now_unix_ms: u64,
    ) -> Result<Self, CapabilityTokenError> {
        if bytes.len() > MAX_CAPABILITY_TOKEN_BYTES {
            return Err(CapabilityTokenError::TooLarge);
        }
        let encoded =
            core::str::from_utf8(bytes).map_err(|_| CapabilityTokenError::MalformedFormat)?;
        Self::verify(encoded, public_key_bytes, now_unix_ms)
    }

    /// Verified claims carried by this token.
    #[must_use]
    pub const fn claims(&self) -> &CapabilityClaims {
        &self.claims
    }

    /// Exact JSON payload bytes covered by the signature.
    #[must_use]
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload_bytes
    }

    /// Raw 64-byte Ed25519 signature.
    #[must_use]
    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// Domain-separated SHA-256 digest of the token for safe audit logging.
    #[must_use]
    pub fn token_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(TOKEN_DIGEST_DOMAIN);
        hasher.update((self.payload_bytes.len() as u64).to_be_bytes());
        hasher.update(&self.payload_bytes);
        hasher.update(self.signature);
        hasher.finalize().into()
    }
}

impl core::fmt::Debug for SignedCapabilityToken {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SignedCapabilityToken")
            .field("token_id", &self.claims.token_id)
            .field("sub", &self.claims.sub)
            .field("org_or_faction", &self.claims.org_or_faction)
            .field("authority_class", &self.claims.authority_class)
            .field("expires_at_unix_ms", &self.claims.expires_at_unix_ms)
            .field("signature", &"[redacted]")
            .finish()
    }
}

/// Derives the 32-byte Ed25519 public key from a 32-byte Ed25519 secret seed.
#[must_use]
pub fn public_key_from_secret(secret_key_bytes: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret_key_bytes)
        .verifying_key()
        .to_bytes()
}

/// Decodes a 64-character ASCII hexadecimal Ed25519 public key without
/// surrounding whitespace.
///
/// # Errors
///
/// Returns [`CapabilityTokenError::InvalidPublicKey`] if the input is not 64
/// ASCII hex digits or does not decode to a valid curve point.
pub fn decode_public_key_hex(value: &str) -> Result<[u8; 32], CapabilityTokenError> {
    if value.len() != 64 {
        return Err(CapabilityTokenError::InvalidPublicKey);
    }
    let mut bytes = [0u8; 32];
    for (output, [high, low]) in bytes.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        let hi = hex_digit(*high).ok_or(CapabilityTokenError::InvalidPublicKey)?;
        let lo = hex_digit(*low).ok_or(CapabilityTokenError::InvalidPublicKey)?;
        *output = (hi << 4) | lo;
    }
    VerifyingKey::from_bytes(&bytes).map_err(|_| CapabilityTokenError::InvalidPublicKey)?;
    Ok(bytes)
}

/// Encodes bytes as lowercase hexadecimal text.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn signing_message(payload_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + payload_bytes.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(payload_bytes);
    message
}

const fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
