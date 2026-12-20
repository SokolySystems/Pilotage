# services/ — optional central services

Central services support sessions but must never be required for the real-time data
path or for session existence
([ADR-0003](../docs/adr/0003-separate-responsibility-planes.md),
[ADR-0004](../docs/adr/0004-host-oriented-topology.md)).

Planned contents:

- `identity-admission/` — optional passkey/OIDC identity admission crate
  (`pilotage-identity-admission`) that verifies identity tokens, maps roles
  with a deny-by-default policy, mints short-lived Ed25519 capability tokens,
  and verifies step-up approval proofs.

Fleet orchestration, organizational policy services, and QUIC-relay provisioning join
later as separate deployables; none of them enter the session data-plane correctness
boundary.
