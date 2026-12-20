use super::*;
use crate::scopes::{DIRECT_SCOPE, MOTION_SCOPE};

fn test_secret_key() -> [u8; 32] {
    [0x42; 32]
}

fn sample_claims() -> CapabilityClaims {
    CapabilityClaims {
        token_id: "tok-001".to_owned(),
        sub: "pilot-alice".to_owned(),
        org_or_faction: "alpha-wing".to_owned(),
        authority_class: AuthorityClass::Supervisor,
        allowed_vehicles: vec![VehicleId::new(10), VehicleId::new(20)],
        all_vehicles: false,
        allowed_scopes: vec![ScopeId::new(MOTION_SCOPE)],
        may_approve: true,
        issued_at_unix_ms: 1_000,
        expires_at_unix_ms: 61_000,
    }
}

#[test]
fn sign_encode_and_verify_round_trips() {
    let secret = test_secret_key();
    let public = public_key_from_secret(&secret);
    let claims = sample_claims();

    let token = SignedCapabilityToken::sign(claims.clone(), &secret).expect("sign");
    let encoded = token.encode();
    assert!(encoded.starts_with(CAPABILITY_TOKEN_PREFIX));
    assert!(SignedCapabilityToken::is_capability_token_bytes(
        encoded.as_bytes()
    ));
    assert!(!SignedCapabilityToken::is_capability_token_bytes(b"001122"));

    let verified = SignedCapabilityToken::verify(&encoded, &public, 10_000).expect("verify");
    assert_eq!(verified.claims(), &claims);
    assert_eq!(verified.token_digest(), token.token_digest());
    assert!(verified.claims().allows_vehicle(VehicleId::new(10)));
    assert!(!verified.claims().allows_vehicle(VehicleId::new(99)));
    assert!(verified.claims().allows_scope(&ScopeId::new(MOTION_SCOPE)));
    assert!(!verified.claims().allows_scope(&ScopeId::new(DIRECT_SCOPE)));
    assert!(verified.claims().allows_approval());

    let debug = format!("{verified:?}");
    assert!(debug.contains("tok-001"));
    assert!(debug.contains("[redacted]"));
}

#[test]
fn expired_and_not_yet_valid_tokens_are_rejected() {
    let secret = test_secret_key();
    let public = public_key_from_secret(&secret);
    let token = SignedCapabilityToken::sign(sample_claims(), &secret).expect("sign");
    let encoded = token.encode();

    assert_eq!(
        SignedCapabilityToken::verify(&encoded, &public, 999),
        Err(CapabilityTokenError::NotYetValid {
            issued_at_unix_ms: 1_000,
            now_unix_ms: 999,
        })
    );
    assert_eq!(
        SignedCapabilityToken::verify(&encoded, &public, 61_000),
        Err(CapabilityTokenError::Expired {
            expires_at_unix_ms: 61_000,
            now_unix_ms: 61_000,
        })
    );
}

#[test]
fn tampered_payload_or_signature_is_rejected() {
    let secret = test_secret_key();
    let public = public_key_from_secret(&secret);
    let token = SignedCapabilityToken::sign(sample_claims(), &secret).expect("sign");
    let mut forged = token.claims().clone();
    forged.all_vehicles = true;
    let forged_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).expect("json"));
    let forged_sig = URL_SAFE_NO_PAD.encode(token.signature());
    let forged_token = format!("{CAPABILITY_TOKEN_PREFIX}{forged_payload}.{forged_sig}");
    assert_eq!(
        SignedCapabilityToken::verify(&forged_token, &public, 5_000),
        Err(CapabilityTokenError::InvalidSignature)
    );

    let other_public = public_key_from_secret(&[0x77; 32]);
    assert_eq!(
        SignedCapabilityToken::verify(&token.encode(), &other_public, 5_000),
        Err(CapabilityTokenError::InvalidSignature)
    );
}

#[test]
fn wildcard_vehicles_and_empty_fields_behave_fail_closed() {
    let secret = test_secret_key();
    let mut claims = sample_claims();
    claims.all_vehicles = true;
    claims.allowed_vehicles.clear();
    let token = SignedCapabilityToken::sign(claims, &secret).expect("sign");
    assert!(token.claims().allows_vehicle(VehicleId::new(999)));

    let mut empty_sub = sample_claims();
    empty_sub.sub = "   ".to_owned();
    assert_eq!(
        SignedCapabilityToken::sign(empty_sub, &secret),
        Err(CapabilityTokenError::EmptyField("sub"))
    );

    let mut bad_window = sample_claims();
    bad_window.expires_at_unix_ms = bad_window.issued_at_unix_ms;
    assert_eq!(
        SignedCapabilityToken::sign(bad_window, &secret),
        Err(CapabilityTokenError::InvalidValidityWindow)
    );
}

#[test]
fn public_key_hex_round_trips_and_rejects_bad_input() {
    let public = public_key_from_secret(&test_secret_key());
    let hex = encode_hex(&public);
    assert_eq!(decode_public_key_hex(&hex), Ok(public));
    assert_eq!(decode_public_key_hex(&hex.to_uppercase()), Ok(public));
    assert_eq!(
        decode_public_key_hex("abcd"),
        Err(CapabilityTokenError::InvalidPublicKey)
    );
}
