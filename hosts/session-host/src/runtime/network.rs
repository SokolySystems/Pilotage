//! Bind policy and secret loading for the session transport.

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use pilotage_authority::{AdmissionPolicy, AuthzDecision};
use pilotage_protocol::{
    CapabilityClaims, CapabilityTokenError, JoinToken, JoinTokenError, ScopeId,
    SignedCapabilityToken, VehicleId, decode_public_key_hex,
};

/// Network admission policy, independent of the selected vehicle adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkOptions {
    /// Interface address to bind. The default accepts only local connections.
    pub bind_ip: IpAddr,
    /// Required admission secret, including on loopback when configured.
    pub join_token: Option<JoinToken>,
    /// The secret that admits a client as a mission approver. Without it,
    /// every admitted client may approve.
    pub approver_token: Option<JoinToken>,
    /// Optional Ed25519 public key used to verify `cap.v1.*` capability tokens.
    pub admission_pubkey: Option<[u8; 32]>,
}

/// Identity established when a connection passes admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedIdentity {
    /// Verified principal subject when admitted via a signed capability token.
    pub subject: Option<String>,
    /// Whether this connection may approve mission proposals and releases.
    pub may_approve: bool,
    /// Verified capability claims when admitted via a signed capability token.
    pub claims: Option<CapabilityClaims>,
}

/// The secrets and keys a connection's first frame is checked against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Admission {
    /// See [`NetworkOptions::join_token`].
    pub join_token: Option<JoinToken>,
    /// See [`NetworkOptions::approver_token`].
    pub approver_token: Option<JoinToken>,
    /// See [`NetworkOptions::admission_pubkey`].
    pub admission_pubkey: Option<[u8; 32]>,
    /// Deny-by-default authorization policy applied to capability tokens.
    pub policy: AdmissionPolicy,
}

impl Admission {
    /// `None` refuses the presented secret; `Some(may_approve)` admits.
    /// The approver secret admits on its own.
    #[must_use]
    pub fn check(&self, presented: &[u8]) -> Option<bool> {
        if self
            .approver_token
            .as_ref()
            .is_some_and(|token| token.matches(presented))
        {
            return Some(true);
        }
        let joined = self
            .join_token
            .as_ref()
            .is_none_or(|token| token.matches(presented));
        joined.then_some(self.approver_token.is_none())
    }

    /// Checks either a `cap.v1.*` [`SignedCapabilityToken`] (when the token
    /// prefix is present) or a legacy 32-byte [`JoinToken`].
    #[must_use]
    pub fn check_at(&self, presented: &[u8], now_unix_ms: u64) -> Option<AdmittedIdentity> {
        if SignedCapabilityToken::is_capability_token_bytes(presented) {
            let pubkey = self.admission_pubkey.as_ref()?;
            let verified =
                SignedCapabilityToken::verify_bytes(presented, pubkey, now_unix_ms).ok()?;
            let claims = verified.claims();
            if !self
                .policy
                .check_token_window(claims, now_unix_ms)
                .is_allowed()
            {
                return None;
            }
            if !self.policy.check_org(claims).is_allowed() {
                return None;
            }
            return Some(AdmittedIdentity {
                subject: Some(claims.sub.clone()),
                may_approve: claims.may_approve,
                claims: Some(claims.clone()),
            });
        }
        if self.admission_pubkey.is_some()
            && self.join_token.is_none()
            && self.approver_token.is_none()
        {
            return None;
        }
        let may_approve = self.check(presented)?;
        Some(AdmittedIdentity {
            subject: None,
            may_approve,
            claims: None,
        })
    }

    /// Enforces capability scope/vehicle/expiry policy when claims are
    /// present; legacy shared-secret sessions remain permitted.
    #[must_use]
    pub fn check_lease_allowed(
        &self,
        claims: Option<&CapabilityClaims>,
        vehicle: VehicleId,
        scope: &ScopeId,
        now_unix_ms: u64,
    ) -> AuthzDecision {
        match claims {
            Some(claims) => self.policy.check_scope(claims, vehicle, scope, now_unix_ms),
            None => AuthzDecision::Allowed,
        }
    }
}

impl Default for NetworkOptions {
    fn default() -> Self {
        Self {
            bind_ip: Ipv4Addr::LOCALHOST.into(),
            join_token: None,
            approver_token: None,
            admission_pubkey: None,
        }
    }
}

/// Network configuration cannot provide the requested admission boundary.
#[derive(Debug, thiserror::Error)]
pub enum NetworkError {
    /// Remote interfaces require an admission secret.
    #[error("non-loopback bind {bind_ip} requires a join-token file")]
    RemoteTokenRequired {
        /// Requested interface address.
        bind_ip: IpAddr,
    },
    /// The secret file path must be absolute.
    #[error("join-token file path must be absolute: {path}")]
    RelativeTokenPath {
        /// Requested file path.
        path: PathBuf,
    },
    /// The secret file could not be read.
    #[error("cannot read join-token file {path}: {source}")]
    TokenRead {
        /// Requested file path.
        path: PathBuf,
        /// File access error.
        #[source]
        source: std::io::Error,
    },
    /// The secret file does not contain a valid token.
    #[error("invalid join-token file {path}: {source}")]
    TokenFormat {
        /// Requested file path.
        path: PathBuf,
        /// Format error without secret contents.
        #[source]
        source: JoinTokenError,
    },
    /// The admission public-key file does not contain a valid Ed25519 key.
    #[error("invalid admission public-key file {path}: {source}")]
    PubkeyFormat {
        /// Requested file path.
        path: PathBuf,
        /// Format error without key contents.
        #[source]
        source: CapabilityTokenError,
    },
}

impl NetworkOptions {
    /// Read a 64-digit hexadecimal token file, with optional surrounding whitespace.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] if the path, contents, or bind policy is invalid.
    pub fn from_token_file_blocking(
        bind_ip: IpAddr,
        path: Option<&Path>,
    ) -> Result<Self, NetworkError> {
        let options = Self {
            bind_ip,
            join_token: path.map(read_token_blocking).transpose()?,
            approver_token: None,
            admission_pubkey: None,
        };
        options.validate()?;
        Ok(options)
    }

    /// Adds the mission approver secret from a token file.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] if the path or contents are invalid.
    pub fn with_approver_token_file_blocking(
        mut self,
        path: Option<&Path>,
    ) -> Result<Self, NetworkError> {
        self.approver_token = path.map(read_token_blocking).transpose()?;
        Ok(self)
    }

    /// Adds the Ed25519 public key used to verify `cap.v1.*` capability tokens.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError`] if the path or key contents are invalid.
    pub fn with_admission_pubkey_file_blocking(
        mut self,
        path: Option<&Path>,
    ) -> Result<Self, NetworkError> {
        self.admission_pubkey = path.map(read_pubkey_blocking).transpose()?;
        self.validate()?;
        Ok(self)
    }

    /// The secrets each connection is admitted against.
    #[must_use]
    pub fn admission(&self) -> Admission {
        Admission {
            join_token: self.join_token.clone(),
            approver_token: self.approver_token.clone(),
            admission_pubkey: self.admission_pubkey,
            policy: AdmissionPolicy::new(),
        }
    }

    /// Require credentials before exposing a non-loopback interface.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::RemoteTokenRequired`] for an unprotected remote bind.
    pub fn validate(&self) -> Result<(), NetworkError> {
        if !self.bind_ip.is_loopback()
            && self.join_token.is_none()
            && self.admission_pubkey.is_none()
        {
            return Err(NetworkError::RemoteTokenRequired {
                bind_ip: self.bind_ip,
            });
        }
        Ok(())
    }
}

pub(crate) fn read_token_blocking(path: &Path) -> Result<JoinToken, NetworkError> {
    if !path.is_absolute() {
        return Err(NetworkError::RelativeTokenPath {
            path: path.to_owned(),
        });
    }
    let read_error = |source| NetworkError::TokenRead {
        path: path.to_owned(),
        source,
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(read_error)?
        .take(256)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() >= 256 {
        return Err(NetworkError::TokenFormat {
            path: path.to_owned(),
            source: JoinTokenError::InvalidLength,
        });
    }
    let value = std::str::from_utf8(&bytes).map_err(|_| NetworkError::TokenFormat {
        path: path.to_owned(),
        source: JoinTokenError::InvalidHex,
    })?;
    JoinToken::from_hex(value.trim()).map_err(|source| NetworkError::TokenFormat {
        path: path.to_owned(),
        source,
    })
}

pub(crate) fn read_pubkey_blocking(path: &Path) -> Result<[u8; 32], NetworkError> {
    if !path.is_absolute() {
        return Err(NetworkError::RelativeTokenPath {
            path: path.to_owned(),
        });
    }
    let read_error = |source| NetworkError::TokenRead {
        path: path.to_owned(),
        source,
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(read_error)?
        .take(256)
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if bytes.len() >= 256 {
        return Err(NetworkError::PubkeyFormat {
            path: path.to_owned(),
            source: CapabilityTokenError::InvalidPublicKey,
        });
    }
    let value = std::str::from_utf8(&bytes).map_err(|_| NetworkError::PubkeyFormat {
        path: path.to_owned(),
        source: CapabilityTokenError::InvalidPublicKey,
    })?;
    decode_public_key_hex(value.trim()).map_err(|source| NetworkError::PubkeyFormat {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests;
