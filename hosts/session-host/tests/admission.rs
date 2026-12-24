//! Session admission through the production WebTransport host.

#![cfg(test)]

#[path = "admission/client.rs"]
mod client;
use client::*;
use pilotage_protocol::{
    ADMISSION_REJECTED_CLOSE_CODE, AuthorityClass, CapabilityClaims, JoinToken, MOTION_SCOPE,
    ScopeId, SignedCapabilityToken, VehicleId, public_key_from_secret, wire,
};
use pilotage_session_host::cli::AdapterKind;
use pilotage_session_host::runtime::{self, NetworkOptions, RuntimeOptions};
use std::net::Ipv4Addr;
use wtransport::error::ConnectionError;

#[test]
fn default_bind_is_local_and_remote_bind_requires_credentials_before_startup() {
    runtime().block_on(async {
        let local = start_host(None).await;
        assert_eq!(local.local_addr.ip(), Ipv4Addr::LOCALHOST);
        local.shutdown().await;
        let error = runtime::start_with_options(
            0,
            AdapterKind::Reference,
            RuntimeOptions {
                network: NetworkOptions {
                    bind_ip: Ipv4Addr::UNSPECIFIED.into(),
                    join_token: None,
                    approver_token: None,
                    admission_pubkey: None,
                },
                ..RuntimeOptions::default()
            },
        )
        .await
        .err()
        .expect("remote bind must fail");
        assert!(matches!(
            error,
            pilotage_session_host::error::HostError::Network(_)
        ));
    });
}

#[test]
fn configured_token_is_required_on_loopback_and_bad_first_frames_receive_no_state() {
    runtime().block_on(async {
        let host = start_host(Some(token())).await;
        let mut wrong = hello(Some(&JoinToken::from_hex(&"cd".repeat(32)).unwrap()));
        wrong.extend(media_attach());
        for bytes in [
            wrong,
            hello(None),
            lease(),
            media_attach(),
            vec![0x81, 0x80, 0x04],
        ] {
            let mut client = Client::connect(host.local_addr).await;
            client.send.write_all(&bytes).await.unwrap();
            client.assert_rejected_without_state().await;
        }
        host.shutdown().await;
    });
}

#[test]
fn a_valid_hello_keeps_pipelined_commands_and_credentials_do_not_grant_a_lease() {
    runtime().block_on(async {
        let host = start_host(Some(token())).await;
        let mut client = Client::connect(host.local_addr).await;
        client.send.write_all(&hello(Some(&token()))).await.unwrap();
        let welcome = client.welcome().await;
        assert!(
            welcome
                .scope_holders
                .iter()
                .all(|scope| scope.holder.is_none())
        );
        client.send.write_all(&lease()).await.unwrap();
        let granted = client.lease_response().await;
        assert!(granted.granted);
        client
            .connection
            .close(wtransport::VarInt::from_u32(0), b"done");
        host.shutdown().await;

        let host = start_host(Some(token())).await;
        let mut client = Client::connect(host.local_addr).await;
        let mut pipeline = hello(Some(&token()));
        pipeline.extend(lease());
        client.send.write_all(&pipeline).await.unwrap();
        client.welcome().await;
        assert!(client.lease_response().await.granted);
        client
            .connection
            .close(wtransport::VarInt::from_u32(0), b"done");
        host.shutdown().await;
    });
}

const ISSUER_SECRET: [u8; 32] = [0x61; 32];

/// A hello with a token of the host's issuer that names `vehicle` alone.
fn hello_for_vehicle(vehicle: u64) -> Vec<u8> {
    let claims = CapabilityClaims {
        token_id: format!("token-{vehicle}"),
        sub: "pilot-1".to_owned(),
        org_or_faction: "alpha".to_owned(),
        authority_class: AuthorityClass::Operator,
        allowed_vehicles: vec![VehicleId::new(vehicle)],
        all_vehicles: false,
        allowed_scopes: vec![ScopeId::new(MOTION_SCOPE)],
        may_approve: false,
        issued_at_unix_ms: 1_000,
        expires_at_unix_ms: 4_000_000_000_000,
    };
    let signed = SignedCapabilityToken::sign(claims, &ISSUER_SECRET).unwrap();
    hello_with(signed.encode_bytes())
}

#[test]
fn a_capability_token_leases_its_own_vehicle_and_is_refused_any_other() {
    runtime().block_on(async {
        let host = start_host_with(NetworkOptions {
            admission_pubkey: Some(public_key_from_secret(&ISSUER_SECRET)),
            ..NetworkOptions::default()
        })
        .await;

        let mut other = Client::connect(host.local_addr).await;
        other.send.write_all(&hello_for_vehicle(2)).await.unwrap();
        other.welcome().await;
        other.send.write_all(&lease()).await.unwrap();
        let refused = other.lease_response().await;
        assert!(!refused.granted);
        assert_eq!(
            refused.reason,
            wire::LeaseDenialReason::NotAuthorized as i32
        );

        let mut own = Client::connect(host.local_addr).await;
        own.send.write_all(&hello_for_vehicle(1)).await.unwrap();
        own.welcome().await;
        own.send.write_all(&lease()).await.unwrap();
        assert!(own.lease_response().await.granted);

        for client in [other, own] {
            client
                .connection
                .close(wtransport::VarInt::from_u32(0), b"done");
        }
        host.shutdown().await;
    });
}

#[test]
fn unconfigured_loopback_accepts_an_empty_token_but_repeated_hello_is_rejected() {
    runtime().block_on(async {
        let host = start_host(None).await;
        let mut client = Client::connect(host.local_addr).await;
        client.send.write_all(&hello(None)).await.unwrap();
        client.welcome().await;
        client.send.write_all(&hello(None)).await.unwrap();
        assert_rejection(bounded(client.connection.closed()).await);
        host.shutdown().await;
    });
}

#[test]
fn missing_stream_and_partial_hello_expire_without_publishing_state() {
    runtime().block_on(async {
        let host = start_host(Some(token())).await;
        let no_stream = connect(host.local_addr).await;
        let mut partial = Client::connect(host.local_addr).await;
        partial.send.write_all(&[0x80]).await.unwrap();
        let (closed, ()) = tokio::join!(
            bounded(no_stream.closed()),
            partial.assert_rejected_without_state(),
        );
        assert_rejection(closed);
        assert!(no_stream.accept_uni().await.is_err());
        assert!(no_stream.receive_datagram().await.is_err());
        host.shutdown().await;
    });
}

#[test]
fn disconnect_releases_the_authenticated_lease_and_reconnect_requires_fresh_admission() {
    runtime().block_on(async {
        let host = start_host(Some(token())).await;
        let mut owner = Client::connect(host.local_addr).await;
        owner.send.write_all(&hello(Some(&token()))).await.unwrap();
        owner.welcome().await;
        owner.send.write_all(&lease()).await.unwrap();
        let old = owner.lease_response().await;
        assert!(old.granted);
        let mut observer = Client::connect(host.local_addr).await;
        observer
            .send
            .write_all(&hello(Some(&token())))
            .await
            .unwrap();
        observer.welcome().await;
        let mut events = bounded(observer.connection.accept_uni()).await.unwrap();
        owner
            .connection
            .close(wtransport::VarInt::from_u32(0), b"lost");
        wait_for_holder_link_loss(&mut events).await;
        observer.send.write_all(&lease()).await.unwrap();
        let new = observer.lease_response().await;
        assert!(new.granted);
        assert_ne!(old.generation, new.generation);
        let mut reconnect = Client::connect(host.local_addr).await;
        reconnect.send.write_all(&hello(None)).await.unwrap();
        reconnect.assert_rejected_without_state().await;
        observer
            .connection
            .close(wtransport::VarInt::from_u32(0), b"done");
        host.shutdown().await;
    });
}

fn assert_rejection(error: ConnectionError) {
    let ConnectionError::ApplicationClosed(close) = error else {
        panic!("expected application rejection, got {error}");
    };
    assert_eq!(
        close.code().into_inner(),
        u64::from(ADMISSION_REJECTED_CLOSE_CODE)
    );
    assert_eq!(close.reason(), b"admission rejected");
}

async fn wait_for_holder_link_loss(recv: &mut wtransport::RecvStream) {
    bounded(async {
        let mut tag = [0];
        recv.read_exact(&mut tag).await.unwrap();
        assert_eq!(tag, [1]);
        let mut pending = Vec::new();
        loop {
            let envelope = read_frame(recv, &mut pending).await;
            if let Some(wire::envelope::Payload::AuthorityEvent(event)) = envelope.payload
                && matches!(event.event,
                    Some(wire::authority_event::Event::WarningRaised(warning))
                        if warning.kind == wire::WarningKind::HolderLinkLost as i32)
            {
                return;
            }
        }
    })
    .await;
}
