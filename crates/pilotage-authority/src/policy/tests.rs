use super::*;
use crate::AuthorityEngine;
use pilotage_protocol::{DIRECT_SCOPE, MOTION_SCOPE};

fn claims(class: AuthorityClass, may_approve: bool, all_vehicles: bool) -> CapabilityClaims {
    CapabilityClaims {
        token_id: "tok-policy".to_owned(),
        sub: "pilot-1".to_owned(),
        org_or_faction: "blue".to_owned(),
        authority_class: class,
        allowed_vehicles: vec![VehicleId::new(1)],
        all_vehicles,
        allowed_scopes: vec![ScopeId::new(MOTION_SCOPE)],
        may_approve,
        issued_at_unix_ms: 1_000,
        expires_at_unix_ms: 10_000,
    }
}

fn policy_and_engine() -> (AdmissionPolicy, AuthorityEngine) {
    (
        AdmissionPolicy::new().with_required_org("blue"),
        AuthorityEngine::new(),
    )
}

#[test]
fn an_operator_is_held_to_the_vehicles_and_scopes_of_the_token() {
    let (policy, engine) = policy_and_engine();
    let op = claims(AuthorityClass::Operator, false, false);

    assert_eq!(
        engine.authorize_vehicle(&policy, &op, VehicleId::new(1), 5_000),
        AuthzDecision::Allowed
    );
    assert_eq!(
        engine.authorize_vehicle(&policy, &op, VehicleId::new(2), 5_000),
        AuthzDecision::Denied(AuthzDenialReason::VehicleNotAllowed(VehicleId::new(2)))
    );
    assert_eq!(
        engine.authorize_scope(
            &policy,
            &op,
            VehicleId::new(1),
            &ScopeId::new(MOTION_SCOPE),
            5_000
        ),
        AuthzDecision::Allowed
    );
    assert_eq!(
        engine.authorize_scope(
            &policy,
            &op,
            VehicleId::new(1),
            &ScopeId::new(DIRECT_SCOPE),
            5_000
        ),
        AuthzDecision::Denied(AuthzDenialReason::ScopeNotAllowed(ScopeId::new(
            DIRECT_SCOPE
        )))
    );
}

#[test]
fn a_token_out_of_its_time_or_of_another_org_is_refused() {
    let (policy, engine) = policy_and_engine();
    let op = claims(AuthorityClass::Operator, false, false);

    assert_eq!(
        engine.authorize_vehicle(&policy, &op, VehicleId::new(1), 10_000),
        AuthzDecision::Denied(AuthzDenialReason::TokenExpired)
    );

    let mut red = op.clone();
    red.org_or_faction = "red".to_owned();
    assert_eq!(
        engine.authorize_vehicle(&policy, &red, VehicleId::new(1), 5_000),
        AuthzDecision::Denied(AuthzDenialReason::OrgMismatch {
            expected: "blue".to_owned(),
            actual: "red".to_owned(),
        })
    );
}

#[test]
fn only_a_supervisor_approves_and_overrides() {
    let (policy, engine) = policy_and_engine();
    let op = claims(AuthorityClass::Operator, false, false);

    assert_eq!(
        engine.authorize_approval(&policy, &op, 5_000),
        AuthzDecision::Denied(AuthzDenialReason::ApprovalNotAllowed)
    );
    assert_eq!(
        engine.authorize_override(
            &policy,
            &op,
            VehicleId::new(1),
            &ScopeId::new(MOTION_SCOPE),
            5_000
        ),
        AuthzDecision::Denied(AuthzDenialReason::InsufficientAuthorityClass {
            required: AuthorityClass::Supervisor,
            actual: AuthorityClass::Operator,
        })
    );

    let sup = claims(AuthorityClass::Supervisor, true, true);
    assert_eq!(
        engine.authorize_approval(&policy, &sup, 5_000),
        AuthzDecision::Allowed
    );
    assert_eq!(
        engine.authorize_override(
            &policy,
            &sup,
            VehicleId::new(99),
            &ScopeId::new(MOTION_SCOPE),
            5_000
        ),
        AuthzDecision::Allowed
    );
}
