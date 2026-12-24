use super::*;
use pilotage_protocol::{
    AuthorityClass, CapabilityClaims, DIRECT_SCOPE, MOTION_SCOPE, SignedCapabilityToken,
    encode_hex, public_key_from_secret,
};

#[test]
fn remote_interfaces_require_a_token_but_local_defaults_are_usable() {
    assert_eq!(
        NetworkOptions::default().bind_ip,
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert!(NetworkOptions::default().validate().is_ok());
    for address in ["0.0.0.0", "::", "192.0.2.2"] {
        let mut options = NetworkOptions {
            bind_ip: address.parse().unwrap(),
            join_token: None,
            approver_token: None,
            admission_pubkey: None,
        };
        assert!(matches!(
            options.validate(),
            Err(NetworkError::RemoteTokenRequired { .. })
        ));
        options.join_token = Some(JoinToken::from_hex(&"ab".repeat(32)).unwrap());
        assert!(options.validate().is_ok());
    }
}

#[test]
fn a_relative_token_file_is_refused_before_reading() {
    assert!(matches!(
        NetworkOptions::from_token_file_blocking(
            Ipv4Addr::LOCALHOST.into(),
            Some(Path::new("token"))
        ),
        Err(NetworkError::RelativeTokenPath { .. })
    ));
}

#[test]
fn token_file_accepts_surrounding_whitespace_and_redacts_loaded_options() {
    let secret = "aB".repeat(32);
    let file = TokenFile::new("valid", format!(" \n{secret}\t\r\n").as_bytes());
    let options =
        NetworkOptions::from_token_file_blocking(Ipv4Addr::UNSPECIFIED.into(), Some(&file.0))
            .unwrap();
    assert_eq!(
        options.join_token,
        Some(JoinToken::from_hex(&secret).unwrap())
    );
    assert!(!format!("{options:?}").contains(&secret));
}

#[test]
fn invalid_token_file_reports_its_path_without_contents() {
    let secret = format!("{}?", "a".repeat(63));
    let file = TokenFile::new("invalid", secret.as_bytes());
    let error = NetworkOptions::from_token_file_blocking(Ipv4Addr::LOCALHOST.into(), Some(&file.0))
        .unwrap_err();
    assert!(matches!(
        error,
        NetworkError::TokenFormat {
            source: JoinTokenError::InvalidHex,
            ..
        }
    ));
    assert!(error.to_string().contains(file.0.to_str().unwrap()));
    assert!(!format!("{error} {error:?}").contains(&secret));
}

#[test]
fn oversized_token_file_is_bounded_and_missing_file_preserves_io_error() {
    let file = TokenFile::new("oversized", &vec![b'a'; 4096]);
    assert!(matches!(
        NetworkOptions::from_token_file_blocking(Ipv4Addr::LOCALHOST.into(), Some(&file.0)),
        Err(NetworkError::TokenFormat {
            source: JoinTokenError::InvalidLength,
            ..
        })
    ));
    std::fs::remove_file(&file.0).unwrap();
    let error = NetworkOptions::from_token_file_blocking(Ipv4Addr::LOCALHOST.into(), Some(&file.0))
        .unwrap_err();
    assert!(matches!(
        error,
        NetworkError::TokenRead { source, path }
            if source.kind() == std::io::ErrorKind::NotFound && path == file.0
    ));
}

struct TokenFile(PathBuf);

impl TokenFile {
    fn new(label: &str, contents: &[u8]) -> Self {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!(
            "pilotage-admission-{}-{label}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::File::create_new(&path)
            .unwrap()
            .write_all(contents)
            .unwrap();
        Self(path)
    }
}

impl Drop for TokenFile {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}

#[test]
fn the_approver_secret_admits_as_approver_and_the_join_secret_does_not() {
    let join = JoinToken::from_hex(&"ab".repeat(32)).unwrap();
    let approver = JoinToken::from_hex(&"cd".repeat(32)).unwrap();
    let open = super::Admission::default();
    assert_eq!(
        open.check(&[]),
        Some(true),
        "without secrets everyone approves"
    );

    let guarded = super::Admission {
        join_token: Some(join.clone()),
        approver_token: Some(approver.clone()),
        ..super::Admission::default()
    };
    assert_eq!(guarded.check(approver.as_bytes()), Some(true));
    assert_eq!(guarded.check(join.as_bytes()), Some(false));
    assert_eq!(guarded.check(&[]), None);
    assert_eq!(guarded.check(&[0xee; 32]), None);

    let approver_only = super::Admission {
        join_token: None,
        approver_token: Some(approver.clone()),
        ..super::Admission::default()
    };
    assert_eq!(approver_only.check(&[]), Some(false));
    assert_eq!(approver_only.check(approver.as_bytes()), Some(true));
}

const ISSUER_SECRET: [u8; 32] = [0x61; 32];

/// A host that admits by the issuer's public key and requires the org "alpha", with the
/// bytes of a token the issuer signed: vehicle 1, motion only, valid until 10,000 ms.
fn host_and_token() -> (super::Admission, Vec<u8>) {
    let pubkey = public_key_from_secret(&ISSUER_SECRET);
    let key_file = TokenFile::new("pubkey", format!("{}\n", encode_hex(&pubkey)).as_bytes());
    let options = NetworkOptions::default()
        .with_admission_pubkey_file_blocking(Some(&key_file.0))
        .unwrap();
    assert!(options.validate().is_ok());

    let remote = NetworkOptions {
        bind_ip: Ipv4Addr::UNSPECIFIED.into(),
        ..NetworkOptions::default()
    }
    .with_admission_pubkey_file_blocking(Some(&key_file.0))
    .unwrap();
    assert!(remote.validate().is_ok());

    let mut admission = options.admission();
    admission.policy = AdmissionPolicy::new().with_required_org("alpha");

    let claims = CapabilityClaims {
        token_id: "tok-host-1".to_owned(),
        sub: "pilot-1".to_owned(),
        org_or_faction: "alpha".to_owned(),
        authority_class: AuthorityClass::Operator,
        allowed_vehicles: vec![VehicleId::new(1)],
        all_vehicles: false,
        allowed_scopes: vec![ScopeId::new(MOTION_SCOPE)],
        may_approve: false,
        issued_at_unix_ms: 1_000,
        expires_at_unix_ms: 10_000,
    };
    let signed = SignedCapabilityToken::sign(claims, &ISSUER_SECRET).unwrap();
    (admission, signed.encode_bytes())
}

#[test]
fn a_capability_token_leases_only_the_vehicle_and_scope_it_names() {
    let (admission, encoded) = host_and_token();
    let admitted = admission.check_at(&encoded, 5_000).expect("admitted");
    assert_eq!(admitted.subject.as_deref(), Some("pilot-1"));
    assert!(!admitted.may_approve);
    let claims_ref = admitted.claims.as_ref().expect("claims");
    assert!(
        admission
            .check_lease_allowed(
                Some(claims_ref),
                VehicleId::new(1),
                &ScopeId::new(MOTION_SCOPE),
                5_000,
            )
            .is_allowed()
    );
    assert!(
        !admission
            .check_lease_allowed(
                Some(claims_ref),
                VehicleId::new(2),
                &ScopeId::new(MOTION_SCOPE),
                5_000,
            )
            .is_allowed()
    );
    assert!(
        !admission
            .check_lease_allowed(
                Some(claims_ref),
                VehicleId::new(1),
                &ScopeId::new(DIRECT_SCOPE),
                5_000,
            )
            .is_allowed()
    );
}

#[test]
fn an_expired_a_malformed_and_a_foreign_capability_token_are_refused() {
    let (admission, encoded) = host_and_token();
    assert!(admission.check_at(&encoded, 5_000).is_some());
    // Expired token is rejected.
    assert!(admission.check_at(&encoded, 10_000).is_none());
    // Empty/non-capability token is rejected when only admission_pubkey is set.
    assert!(admission.check_at(&[], 5_000).is_none());
    assert!(admission.check_at(b"not-a-token", 5_000).is_none());
    // Wrong org is rejected.
    let mut wrong_org = admission.clone();
    wrong_org.policy = AdmissionPolicy::new().with_required_org("beta");
    assert!(wrong_org.check_at(&encoded, 5_000).is_none());
}
