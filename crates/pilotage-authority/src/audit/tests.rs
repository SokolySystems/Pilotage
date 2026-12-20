use super::*;

fn sample_record(event: AuthzEventKind, reason: &str, ts: u64) -> AuthzAuditRecord {
    AuthzAuditRecord {
        timestamp_unix_ms: ts,
        event,
        principal_sub: "pilot-alice".to_owned(),
        org_or_faction: "alpha".to_owned(),
        token_id: Some("tok-1".to_owned()),
        vehicle: Some(VehicleId::new(1)),
        scope: Some(ScopeId::new("vehicle.motion")),
        action_digest: None,
        reason: reason.to_owned(),
    }
}

#[test]
fn valid_chain_links_from_zero_genesis_and_verifies() {
    let mut log = AuthzAuditLog::new();
    assert!(log.is_empty());
    assert_eq!(log.head_hash(), [0u8; 32]);
    assert_eq!(log.verify(), Ok(()));

    let first_hash = log
        .record(sample_record(AuthzEventKind::AdmissionAllowed, "ok", 100))
        .entry_hash;
    let second = log.record(sample_record(AuthzEventKind::LeaseAllowed, "granted", 200));
    assert_eq!(second.seq, 1);
    assert_eq!(second.prev_hash, first_hash);
    assert_eq!(log.len(), 2);
    assert_eq!(log.verify(), Ok(()));
}

#[test]
fn tampering_with_field_or_chain_is_detected() {
    let mut log = AuthzAuditLog::new();
    log.record(sample_record(AuthzEventKind::AdmissionAllowed, "ok", 100));
    log.record(sample_record(AuthzEventKind::LeaseDenied, "denied", 200));
    log.record(sample_record(
        AuthzEventKind::ApprovalAllowed,
        "signed",
        300,
    ));

    let mut mutated_reason = log.clone();
    mutated_reason.entries_mut()[1].reason = "allowed".to_owned();
    assert_eq!(
        mutated_reason.verify(),
        Err(AuditIntegrityError::EntryHashMismatch { index: 1 })
    );

    let mut mutated_prev = log.clone();
    mutated_prev.entries_mut()[2].prev_hash[0] ^= 0xff;
    assert_eq!(
        mutated_prev.verify(),
        Err(AuditIntegrityError::PrevHashMismatch { index: 2 })
    );

    let mut deleted = log;
    deleted.entries_mut().remove(0);
    assert_eq!(
        deleted.verify(),
        Err(AuditIntegrityError::SequenceMismatch {
            index: 0,
            expected: 0,
            found: 1,
        })
    );
}
