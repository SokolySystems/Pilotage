use pilotage_authority::AuthzEventKind;
use pilotage_protocol::{
    AuthorityClass, MOTION_SCOPE, ScopeId, SignedCapabilityToken, StepUpApprovalProof, VehicleId,
    public_key_from_secret,
};

use crate::{
    AdmissionError, AdmissionPolicyMapper, DeterministicTestVerifier, HighRiskAction,
    IdentityAdmissionService, JwkAlgorithm, OidcError, RauthyConfig, RolePolicyRule,
    StepUpVerifier, StepUpVerifyError, VerifiedIdentity,
};

fn issuer_secret() -> [u8; 32] {
    [0x5a; 32]
}

fn passkey_secret() -> [u8; 32] {
    [0x3c; 32]
}

fn sample_service() -> IdentityAdmissionService<DeterministicTestVerifier> {
    let mut verifier = DeterministicTestVerifier::new();
    verifier.register_token(
        "id-passkey-sup",
        VerifiedIdentity {
            sub: "alice".to_owned(),
            email: Some("alice@example.invalid".to_owned()),
            org_or_faction: "blue".to_owned(),
            roles: vec!["supervisor".to_owned()],
            amr: vec!["hwk".to_owned(), "user".to_owned()],
            issued_at_unix_ms: 1_000,
            expires_at_unix_ms: 60_000,
        },
    );
    verifier.register_token(
        "id-no-passkey",
        VerifiedIdentity {
            sub: "bob".to_owned(),
            email: None,
            org_or_faction: "blue".to_owned(),
            roles: vec!["supervisor".to_owned()],
            amr: vec!["pwd".to_owned()],
            issued_at_unix_ms: 1_000,
            expires_at_unix_ms: 60_000,
        },
    );
    verifier.register_token(
        "id-unmapped-role",
        VerifiedIdentity {
            sub: "mallory".to_owned(),
            email: None,
            org_or_faction: "red".to_owned(),
            roles: vec!["guest".to_owned()],
            amr: vec!["hwk".to_owned()],
            issued_at_unix_ms: 1_000,
            expires_at_unix_ms: 60_000,
        },
    );

    let mapper = AdmissionPolicyMapper::new(30_000).with_rule(RolePolicyRule {
        org_or_faction: "blue".to_owned(),
        role: "supervisor".to_owned(),
        authority_class: AuthorityClass::Supervisor,
        allowed_vehicles: vec![VehicleId::new(7)],
        all_vehicles: false,
        allowed_scopes: vec![ScopeId::new(MOTION_SCOPE)],
        may_approve: true,
        max_ttl_ms: 15_000,
        require_passkey_amr: true,
    });

    let mut step_up = StepUpVerifier::new(20_000);
    step_up.register_credential(
        "alice",
        "cred-alice-1",
        public_key_from_secret(&passkey_secret()),
    );

    IdentityAdmissionService::new(verifier, mapper, issuer_secret(), step_up)
}

#[test]
fn admits_passkey_identity_and_denies_missing_policy_or_amr() {
    let mut service = sample_service();
    let pubkey = public_key_from_secret(&issuer_secret());

    let token = service
        .admit("id-passkey-sup", "tok-100", 5_000)
        .expect("admit");
    let verified = SignedCapabilityToken::verify(&token.encode(), &pubkey, 10_000).expect("verify");
    assert_eq!(verified.claims().sub, "alice");
    assert_eq!(verified.claims().expires_at_unix_ms, 20_000);
    assert!(verified.claims().may_approve);
    assert!(verified.claims().allows_vehicle(VehicleId::new(7)));
    assert!(!verified.claims().allows_vehicle(VehicleId::new(8)));

    assert_eq!(
        service.admit("id-no-passkey", "tok-101", 5_000),
        Err(AdmissionError::PasskeyRequired)
    );
    assert_eq!(
        service.admit("id-unmapped-role", "tok-102", 5_000),
        Err(AdmissionError::NoMatchingPolicy {
            org: "red".to_owned(),
        })
    );
    assert_eq!(
        service.admit("missing", "tok-103", 5_000),
        Err(AdmissionError::Oidc(OidcError::TokenNotFound))
    );

    let log = service.audit_log();
    assert_eq!(log.len(), 4);
    assert_eq!(log.entries()[0].event, AuthzEventKind::AdmissionAllowed);
    assert_eq!(log.entries()[1].event, AuthzEventKind::AdmissionDenied);
    assert_eq!(log.verify(), Ok(()));
}

#[test]
fn verifies_step_up_for_mission_override_and_roe_actions() {
    let mut service = sample_service();
    let challenge = [0x99; 32];
    let actions = [
        HighRiskAction::MissionApproval {
            proposal_digest: [0x12; 32],
        },
        HighRiskAction::EmergencyOverride {
            vehicle: VehicleId::new(7),
            scope: ScopeId::new(MOTION_SCOPE),
            reason: "traffic conflict".to_owned(),
        },
        HighRiskAction::RoeConsentRelease {
            release_id: "roe-42".to_owned(),
            consent_digest: [0x34; 32],
        },
    ];

    for action in &actions {
        let proof = StepUpApprovalProof::sign_ed25519(
            "alice",
            "cred-alice-1",
            action.action_digest(),
            challenge,
            10_000,
            &passkey_secret(),
        );
        assert!(
            service
                .verify_step_up(&proof, action, "alice", "blue", &challenge, 15_000)
                .is_ok()
        );
    }

    let wrong_action_proof = StepUpApprovalProof::sign_ed25519(
        "alice",
        "cred-alice-1",
        actions[0].action_digest(),
        challenge,
        10_000,
        &passkey_secret(),
    );
    assert!(matches!(
        service.verify_step_up(
            &wrong_action_proof,
            &actions[1],
            "alice",
            "blue",
            &challenge,
            15_000,
        ),
        Err(StepUpVerifyError::Proof(_))
    ));
    assert_eq!(service.audit_log().verify(), Ok(()));
}

#[test]
fn rauthy_config_stores_ed25519_jwks_snapshot() {
    let pubkey = public_key_from_secret(&issuer_secret());
    let config = RauthyConfig::new(
        "https://auth.example.invalid/auth/v1",
        "pilotage",
        "https://auth.example.invalid/auth/v1/oidc/certs",
    )
    .with_trusted_key("kid-1", pubkey);
    assert_eq!(config.signing_algorithm, JwkAlgorithm::EdDsa);
    assert_eq!(config.trusted_ed25519_keys.get("kid-1"), Some(&pubkey));
}
