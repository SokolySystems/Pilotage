use super::*;
use crate::capability_token::public_key_from_secret;

#[test]
fn valid_step_up_assertion_verifies_and_returns_binding_digest() {
    let secret = [0x11; 32];
    let public = public_key_from_secret(&secret);
    let action_digest = [0xaa; 32];
    let challenge = [0xbb; 32];

    let proof = StepUpApprovalProof::sign_ed25519(
        "pilot-alice",
        "cred-1",
        action_digest,
        challenge,
        10_000,
        &secret,
    );
    let digest = proof
        .verify_ed25519_assertion(
            &public,
            "pilot-alice",
            &action_digest,
            &challenge,
            15_000,
            30_000,
        )
        .expect("verify");
    assert_eq!(digest, proof.binding_digest());
}

#[test]
fn mismatched_binding_stale_future_or_bad_signature_are_rejected() {
    let secret = [0x11; 32];
    let action_digest = [0xaa; 32];
    let challenge = [0xbb; 32];

    let proof = StepUpApprovalProof::sign_ed25519(
        "pilot-alice",
        "cred-1",
        action_digest,
        challenge,
        10_000,
        &secret,
    );
    assert_eq!(
        proof.verify_binding("pilot-bob", &action_digest, &challenge, 12_000, 30_000),
        Err(StepUpError::PrincipalMismatch)
    );
    assert_eq!(
        proof.verify_binding("pilot-alice", &[0xcc; 32], &challenge, 12_000, 30_000),
        Err(StepUpError::ActionDigestMismatch)
    );
    assert_eq!(
        proof.verify_binding("pilot-alice", &action_digest, &[0xdd; 32], 12_000, 30_000),
        Err(StepUpError::ChallengeMismatch)
    );
    assert_eq!(
        proof.verify_binding("pilot-alice", &action_digest, &challenge, 9_999, 30_000),
        Err(StepUpError::FutureTimestamp {
            timestamp_unix_ms: 10_000,
            now_unix_ms: 9_999,
        })
    );
    assert_eq!(
        proof.verify_binding("pilot-alice", &action_digest, &challenge, 50_000, 30_000),
        Err(StepUpError::StaleProof {
            age_ms: 40_000,
            max_age_ms: 30_000,
        })
    );

    let other_public = public_key_from_secret(&[0x22; 32]);
    assert_eq!(
        proof.verify_ed25519_assertion(
            &other_public,
            "pilot-alice",
            &action_digest,
            &challenge,
            15_000,
            30_000,
        ),
        Err(StepUpError::InvalidSignature)
    );
}
