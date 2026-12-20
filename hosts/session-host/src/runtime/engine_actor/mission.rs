//! Mission traffic through the engine actor (ADR-0052): client intents go
//! to the host's mission lane; the lane's receipts and status go back to
//! clients on the reliable session-events stream. The session engine does
//! not decide mission content, so this traffic bypasses it.

use pilotage_adapter_api::VehicleAdapter;
use pilotage_authority::{AuthzAuditRecord, AuthzDecision, AuthzEventKind};
use pilotage_protocol::{CapabilityClaims, wire};
use pilotage_session::ClientKey;
use tokio::sync::mpsc::error::TrySendError;
use tracing::warn;

use super::{EngineActor, host_unix_ms};
use crate::runtime::connection::ToConnection;
use crate::runtime::mission_lane::LaneInbound;
use crate::runtime::wire_codec::encode_mission_payload;
use pilotage_host_core::engine_actor::MessageClass;

impl<A: VehicleAdapter> EngineActor<A> {
    pub(super) fn on_requester(
        &mut self,
        client: ClientKey,
        requester: pilotage_mission::Requester,
        claims: Option<CapabilityClaims>,
    ) {
        let now_unix_ms = host_unix_ms();
        match claims {
            Some(claims) => {
                self.audit_log.record(AuthzAuditRecord {
                    timestamp_unix_ms: now_unix_ms,
                    event: AuthzEventKind::AdmissionAllowed,
                    principal_sub: claims.sub.clone(),
                    org_or_faction: claims.org_or_faction.clone(),
                    token_id: Some(claims.token_id.clone()),
                    vehicle: None,
                    scope: None,
                    action_digest: None,
                    reason: "capability token admitted".to_owned(),
                });
                self.clients.set_claims(client, claims);
            }
            None => {
                self.audit_log.record(AuthzAuditRecord {
                    timestamp_unix_ms: now_unix_ms,
                    event: AuthzEventKind::AdmissionAllowed,
                    principal_sub: requester.subject.clone(),
                    org_or_faction: String::new(),
                    token_id: None,
                    vehicle: None,
                    scope: None,
                    action_digest: None,
                    reason: if requester.may_approve {
                        "legacy session admitted with approval".to_owned()
                    } else {
                        "legacy session admitted without approval".to_owned()
                    },
                });
            }
        }
        self.clients.set_requester(client, requester);
    }

    pub(super) fn on_mission_intent(
        &mut self,
        client: ClientKey,
        intent: Box<wire::MissionIntent>,
    ) {
        let request_id = intent.request_id.clone();
        if let Some(wire::mission_intent::Action::Approve(ref approval)) = intent.action
            && let Some(claims) = self.clients.claims(client).cloned()
        {
            let now_unix_ms = host_unix_ms();
            let digest: Option<[u8; 32]> = approval.proposal_digest.as_slice().try_into().ok();
            match self.admission_policy.check_approval(&claims, now_unix_ms) {
                AuthzDecision::Allowed => {
                    self.audit_log.record(AuthzAuditRecord {
                        timestamp_unix_ms: now_unix_ms,
                        event: AuthzEventKind::ApprovalAllowed,
                        principal_sub: claims.sub,
                        org_or_faction: claims.org_or_faction,
                        token_id: Some(claims.token_id),
                        vehicle: None,
                        scope: None,
                        action_digest: digest,
                        reason: "mission approval allowed by capability claims".to_owned(),
                    });
                }
                AuthzDecision::Denied(reason) => {
                    self.audit_log.record(AuthzAuditRecord {
                        timestamp_unix_ms: now_unix_ms,
                        event: AuthzEventKind::ApprovalDenied,
                        principal_sub: claims.sub,
                        org_or_faction: claims.org_or_faction,
                        token_id: Some(claims.token_id),
                        vehicle: None,
                        scope: None,
                        action_digest: digest,
                        reason: reason.to_string(),
                    });
                    self.refuse_mission(client, request_id, &reason.to_string());
                    return;
                }
            }
        }
        let Some(lane) = self.mission_lane.as_ref() else {
            self.refuse_mission(client, request_id, "this host runs no mission lane");
            return;
        };
        let requester = self.clients.requester(client);
        match lane.try_send(LaneInbound::Intent {
            client,
            requester,
            intent,
        }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.refuse_mission(
                    client,
                    request_id,
                    "the mission lane is busy; send the intent again",
                );
            }
            Err(TrySendError::Closed(_)) => {
                self.mission_lane = None;
                self.refuse_mission(client, request_id, "the mission lane has stopped");
            }
        }
    }

    pub(super) fn publish_mission(
        &mut self,
        to: Option<ClientKey>,
        payload: wire::envelope::Payload,
    ) {
        let message = ToConnection::AuthorityMessage(encode_mission_payload(payload));
        match to {
            None => self.broadcast(message, MessageClass::AuthorityBroadcast),
            Some(client) => {
                if let Some(sender) = self.clients.sender(client)
                    && sender.try_send(message).is_err()
                {
                    warn!(
                        client = client.as_u64(),
                        "mission receipt not queued for its client"
                    );
                }
            }
        }
    }

    fn refuse_mission(&mut self, client: ClientKey, request_id: String, reason: &str) {
        let receipt = wire::MissionReceipt {
            request_id,
            outcome: wire::MissionReceiptOutcome::Refused as i32,
            reason: reason.to_owned(),
            ..wire::MissionReceipt::default()
        };
        self.publish_mission(
            Some(client),
            wire::envelope::Payload::MissionReceipt(receipt),
        );
    }
}
