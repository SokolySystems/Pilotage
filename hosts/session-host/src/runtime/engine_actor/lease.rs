//! The admission policy's answer to a lease request, before the core sees it.

use pilotage_adapter_api::VehicleAdapter;
use pilotage_authority::{AuthzAuditRecord, AuthzDecision, AuthzEventKind};
use pilotage_protocol::{Generation, LeaseDenialReason, LeaseRequest, LeaseResponse};
use pilotage_session::{ClientKey, OutboundMessage};

use super::{EngineActor, host_unix_ms};
use crate::runtime::connection::ToConnection;

impl<A: VehicleAdapter> EngineActor<A> {
    /// Whether the request of `client` may go on to the core. A client that presented
    /// capability claims is held to them: the answer is recorded, and a refusal is sent
    /// back. A client without claims is the core's to judge.
    pub(super) fn admits_lease(&mut self, client: ClientKey, request: &LeaseRequest) -> bool {
        let Some(claims) = self.clients.claims(client).cloned() else {
            return true;
        };
        let now_unix_ms = host_unix_ms();
        let refusal = match self.admission_policy.check_scope(
            &claims,
            request.vehicle,
            &request.scope,
            now_unix_ms,
        ) {
            AuthzDecision::Allowed => None,
            AuthzDecision::Denied(reason) => Some(reason.to_string()),
        };
        let allowed = refusal.is_none();
        self.audit_log.record(AuthzAuditRecord {
            timestamp_unix_ms: now_unix_ms,
            event: if allowed {
                AuthzEventKind::LeaseAllowed
            } else {
                AuthzEventKind::LeaseDenied
            },
            principal_sub: claims.sub,
            org_or_faction: claims.org_or_faction,
            token_id: Some(claims.token_id),
            vehicle: Some(request.vehicle),
            scope: Some(request.scope.clone()),
            action_digest: None,
            reason: refusal.unwrap_or_else(|| "capability lease allowed".to_owned()),
        });
        if !allowed {
            self.refuse_lease(client, request);
        }
        allowed
    }

    fn refuse_lease(&mut self, client: ClientKey, request: &LeaseRequest) {
        let denied = OutboundMessage::LeaseResponse(LeaseResponse {
            vehicle: request.vehicle,
            scope: request.scope.clone(),
            granted: false,
            generation: Generation::new(0),
            reason: Some(LeaseDenialReason::NotAuthorized),
        });
        self.send_to(
            client,
            ToConnection::BootstrapMessage {
                bytes: pilotage_host_core::wire_codec::encode_envelope_message(&denied),
                opens_media: false,
            },
        );
    }
}
