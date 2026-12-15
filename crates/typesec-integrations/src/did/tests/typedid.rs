use std::sync::Arc;

use typesec_core::{permissions::CanReadSensitive, policy::mint_capability};

use super::super::crypto::unix_time;
use super::super::*;
use super::common::*;

fn profiled_body(body: DidMessageBody) -> DidMessageBody {
    body.with_claim("org", "acme")
        .with_claim("agent_id", "agent:support")
        .with_claim("purpose", "support")
}

#[test]
fn typedid_profile_negotiates_on_protocol_and_mode() {
    let local = vec![TypeDidProfile::ed25519_x25519_chacha20()];
    let remote = vec![TypeDidProfile::ed25519_x25519_chacha20()];
    let selected = TypeDidProfile::negotiate(&local, &remote, "a2a", TypeDidMode::RequestReply)
        .expect("compatible profile");
    assert_eq!(selected.id, "typedid/v1/x25519-chacha20poly1305-ed25519");

    assert!(matches!(
        TypeDidProfile::negotiate(&local, &remote, "smtp", TypeDidMode::Send),
        Err(DidError::NoCompatibleTypeDidProfile)
    ));
}

#[test]
fn typedid_negotiation_uses_strictest_cap_and_combines_obligations() {
    let mut local = TypeDidProfile::ed25519_x25519_chacha20();
    local.max_payload_bytes = Some(1024);
    local.required_claims = vec!["local_claim".to_owned()];
    let mut remote = TypeDidProfile::ed25519_x25519_chacha20();
    remote.max_payload_bytes = Some(128);
    remote.required_claims = vec!["remote_claim".to_owned()];

    let selected =
        TypeDidProfile::negotiate(&[local], &[remote], "https", TypeDidMode::RequestReply)
            .expect("compatible profile");
    assert_eq!(selected.max_payload_bytes, Some(128));
    assert_eq!(selected.required_claims, ["local_claim", "remote_claim"]);
    assert!(
        selected
            .policy_actions
            .contains(&"agent:message".to_owned())
    );
}

#[test]
fn typedid_wrap_rejects_missing_claims_and_unnegotiated_actions() {
    let (alice, agent, resolver, keys) = fixture();
    let profiles = vec![TypeDidProfile::ed25519_x25519_chacha20()];
    let adapter = A2aTypeDidAdapter;
    let missing = adapter.wrap(
        TypeDidWrapRequest {
            id: "missing-claims".to_owned(),
            from: alice.clone(),
            to: agent.clone(),
            conversation_id: "task/claims".to_owned(),
            mode: TypeDidMode::Send,
            body: DidMessageBody::agent_message("room/test", "internal"),
            payload: b"payload",
            local_profiles: &profiles,
            remote_profiles: &profiles,
        },
        &resolver,
        &keys,
    );
    assert!(matches!(missing, Err(DidError::MissingRequiredClaim(_))));

    let mut body = profiled_body(DidMessageBody::agent_message("room/test", "internal"));
    body.action = "memory:forget".to_owned();
    let action = adapter.wrap(
        TypeDidWrapRequest {
            id: "bad-action".to_owned(),
            from: alice,
            to: agent,
            conversation_id: "task/action".to_owned(),
            mode: TypeDidMode::Send,
            body,
            payload: b"payload",
            local_profiles: &profiles,
            remote_profiles: &profiles,
        },
        &resolver,
        &keys,
    );
    assert!(matches!(action, Err(DidError::ActionNotNegotiated(_))));
}

#[test]
fn shared_replay_store_rejects_replay_across_gateway_instances() {
    let (alice, agent, resolver, keys) = ed25519_fixture();
    let envelope = DidEnvelope::prompt(
        "shared-replay",
        alice,
        agent.clone(),
        DidMessageBody::infer_prompt("prompt/shared"),
        b"payload",
        &resolver,
        &keys,
    )
    .expect("envelope");
    let replay = Arc::new(InMemoryReplayStore::new());
    let first = DidMessageGateway::new(
        Arc::new(resolver.clone()),
        Arc::new(keys.clone()),
        agent.clone(),
    )
    .with_replay_store(replay.clone());
    let second =
        DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), agent).with_replay_store(replay);

    first.open_prompt(&envelope).expect("first gateway claims");
    assert!(matches!(
        second.open_prompt(&envelope),
        Err(DidError::Replayed(_))
    ));
}

#[test]
fn typedid_adapter_wraps_and_gateway_opens_opaque_payload() {
    let (alice, agent, resolver, keys) = fixture();
    let profiles = vec![TypeDidProfile::ed25519_x25519_chacha20()];
    let adapter = A2aTypeDidAdapter;
    let payload = br#"{"jsonrpc":"2.0","method":"message/send","params":{"text":"triage case"}}"#;

    let envelope = adapter
        .wrap(
            TypeDidWrapRequest {
                id: "a2a-msg-1".to_owned(),
                from: alice.clone(),
                to: agent.clone(),
                conversation_id: "task/a2a-123".to_owned(),
                mode: TypeDidMode::RequestReply,
                body: profiled_body(DidMessageBody::agent_delegate(
                    "room/acme-support",
                    "secret",
                )),
                payload,
                local_profiles: &profiles,
                remote_profiles: &profiles,
            },
            &resolver,
            &keys,
        )
        .expect("wrapped envelope");

    assert_eq!(
        adapter.content_type(),
        "application/vnd.typedid.envelope+json"
    );
    assert_eq!(
        envelope.message_type,
        "https://typesec.dev/did/message/v1/typedid"
    );
    assert_eq!(envelope.typedid.as_ref().unwrap().protocol, "a2a");
    assert_ne!(envelope.ciphertext.as_bytes(), payload);

    let gateway = TypeDidGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    let verified = gateway.open_message(&envelope).expect("verified typedid");
    assert_eq!(verified.subject(), &alice);
    assert_eq!(verified.conversation().conversation_id, "task/a2a-123");
    assert_eq!(verified.body().action, "agent:delegate");

    let read = mint_capability::<CanReadSensitive, _>(
        &AgentPolicy {
            allowed_subject: verified.subject().to_string(),
        },
        verified.subject().as_str(),
        verified.resource(),
    )
    .expect("read cap");
    assert_eq!(
        verified.payload().clone().reveal(&read).expect("payload"),
        payload
    );
}

#[test]
fn typedid_wrap_enforces_negotiated_payload_cap() {
    let (alice, agent, resolver, keys) = fixture();
    // A negotiated profile with a tiny payload cap; the local profile's cap is
    // what `wrap` enforces.
    let mut small = TypeDidProfile::ed25519_x25519_chacha20();
    small.max_payload_bytes = Some(8);
    let profiles = vec![small];
    let adapter = A2aTypeDidAdapter;

    let result = adapter.wrap(
        TypeDidWrapRequest {
            id: "a2a-too-big".to_owned(),
            from: alice,
            to: agent,
            conversation_id: "task/a2a-456".to_owned(),
            mode: TypeDidMode::RequestReply,
            body: profiled_body(DidMessageBody::agent_delegate(
                "room/acme-support",
                "secret",
            )),
            payload: b"this payload is nine+ bytes",
            local_profiles: &profiles,
            remote_profiles: &profiles,
        },
        &resolver,
        &keys,
    );

    assert!(matches!(
        result,
        Err(DidError::PayloadTooLarge { max: 8, .. })
    ));
}

#[test]
fn typedid_verified_message_exposes_audit_safe_attestation() {
    let (alice, agent, resolver, keys) = ed25519_fixture();
    let envelope = DidEnvelope::typedid(
        "typedid-attestation-1",
        alice.clone(),
        agent.clone(),
        DidMessageBody::agent_message("lakecat:table:events", "internal")
            .with_claim("purpose", "research"),
        TypeDidConversation::new(
            "conversation-1",
            TypeDidMode::RequestReply,
            TypeDidProfile::ed25519_x25519_chacha20().id,
            "a2a",
        )
        .with_expires_at(unix_time() + 300),
        b"secret payload",
        &resolver,
        &keys,
    )
    .expect("typedid envelope");
    let gateway = TypeDidGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    let verified = gateway.open_message(&envelope).expect("verified typedid");
    let attestation = verified.attestation();

    assert_eq!(attestation.subject, alice);
    assert_eq!(attestation.envelope_id, "typedid-attestation-1");
    assert_eq!(attestation.action, "agent:message");
    assert_eq!(attestation.resource, "lakecat:table:events");
    assert_eq!(attestation.privacy, "internal");
    assert_eq!(
        attestation.claims.get("purpose").map(String::as_str),
        Some("research")
    );
    assert_eq!(attestation.protocol, "a2a");
    assert_eq!(attestation.mode, TypeDidMode::RequestReply);
    let context = verified.verified_context();
    assert_eq!(context.subject(), &alice);
    assert_eq!(context.purpose(), Some("research"));
    assert_eq!(context.action(), "agent:message");
    assert_eq!(context.resource(), "lakecat:table:events");
    assert_eq!(context.privacy(), "internal");
    let expected_expiry = envelope
        .typedid
        .as_ref()
        .and_then(|conversation| conversation.expires_at)
        .unwrap()
        .min(envelope.expires_time);
    assert_eq!(context.effective_expires_at(), expected_expiry);
    assert_eq!(context.request_digest(), attestation.envelope_digest);
    assert!(context.request_digest().starts_with("sha256:"));
    assert_eq!(context.attestation(), attestation);
    let serialized = serde_json::to_string(&attestation).unwrap();
    assert!(!serialized.contains("secret payload"));
    assert!(!serialized.contains(&envelope.signature));
}

#[test]
fn typedid_reply_is_bound_to_request_envelope() {
    let (alice, agent, resolver, keys) = fixture();
    let request = DidEnvelope::typedid(
        "band-room-msg-1",
        alice.clone(),
        agent.clone(),
        DidMessageBody::agent_message("room/acme-support", "secret"),
        TypeDidConversation::new(
            "room/acme-support",
            TypeDidMode::RequestReply,
            TypeDidProfile::ed25519_x25519_chacha20().id,
            "band",
        ),
        b"please coordinate with the support agent",
        &resolver,
        &keys,
    )
    .expect("request envelope");
    let request_ref = request.reference();
    let gateway = TypeDidGateway::new(
        Arc::new(resolver.clone()),
        Arc::new(keys.clone()),
        agent.clone(),
    );
    let verified = gateway.open_message(&request).expect("verified request");
    let reply = DidEnvelope::typedid_reply(
        "band-room-reply-1",
        agent.clone(),
        alice.clone(),
        &verified,
        b"support agent accepted the handoff",
        &resolver,
        &keys,
    )
    .expect("reply envelope");

    assert_eq!(reply.typedid.as_ref().unwrap().protocol, "band");
    assert_eq!(reply.body.reply_to, Some(request_ref));

    let reply_gateway = TypeDidGateway::new(Arc::new(resolver), Arc::new(keys), alice);
    let opened_reply = reply_gateway.open_message(&reply).expect("opened reply");
    assert_eq!(opened_reply.subject(), &agent);
}

#[test]
fn typedid_signature_covers_conversation_metadata() {
    let (alice, agent, resolver, keys) = fixture();
    let mut envelope = DidEnvelope::typedid(
        "acp-session-msg-1",
        alice,
        agent.clone(),
        DidMessageBody::agent_message("room/acme-support", "secret"),
        TypeDidConversation::new(
            "session/editor-1",
            TypeDidMode::Send,
            TypeDidProfile::ed25519_x25519_chacha20().id,
            "acp",
        ),
        b"review this private diff",
        &resolver,
        &keys,
    )
    .expect("typedid envelope");
    envelope.typedid.as_mut().unwrap().protocol = "band".to_owned();

    let gateway = TypeDidGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    assert!(matches!(
        gateway.open_message(&envelope),
        Err(DidError::InvalidSignature)
    ));
}

/// A sender that does not honor the receiver's profile (here: it wraps
/// against a looser profile) is rejected by a gateway enforcing its own.
#[test]
fn gateway_enforces_offered_profile_obligations() {
    let (alice, agent, resolver, keys) = fixture();
    let loose = vec![TypeDidProfile::ed25519_x25519_chacha20()];
    let payload = br#"{"text":"a payload larger than eight bytes"}"#;
    let envelope = A2aTypeDidAdapter
        .wrap(
            TypeDidWrapRequest {
                id: "a2a-profile".to_owned(),
                from: alice.clone(),
                to: agent.clone(),
                conversation_id: "task/profile".to_owned(),
                mode: TypeDidMode::RequestReply,
                body: profiled_body(DidMessageBody::agent_delegate("room/acme", "secret")),
                payload,
                local_profiles: &loose,
                remote_profiles: &loose,
            },
            &resolver,
            &keys,
        )
        .expect("wrapped envelope");
    let resolver = Arc::new(resolver);
    let keys = Arc::new(keys);
    let gateway = |profile: TypeDidProfile| {
        TypeDidGateway::new(resolver.clone(), keys.clone(), agent.clone())
            .with_profiles(vec![profile])
    };

    let mut small = loose[0].clone();
    small.max_payload_bytes = Some(8);
    assert!(matches!(
        gateway(small).open_message(&envelope),
        Err(DidError::PayloadTooLarge { max: 8, .. })
    ));

    let mut no_actions = loose[0].clone();
    no_actions.policy_actions.clear();
    assert!(matches!(
        gateway(no_actions).open_message(&envelope),
        Err(DidError::ActionNotNegotiated(_))
    ));

    let mut more_claims = loose[0].clone();
    more_claims.required_claims.push("tenant".to_owned());
    assert!(matches!(
        gateway(more_claims).open_message(&envelope),
        Err(DidError::MissingRequiredClaim(claim)) if claim == "tenant"
    ));

    let mut other = loose[0].clone();
    other.id = "some-other-profile".to_owned();
    assert!(matches!(
        gateway(other).open_message(&envelope),
        Err(DidError::ProfileNotOffered(_))
    ));

    // The profile the sender actually honored opens fine.
    gateway(loose[0].clone())
        .open_message(&envelope)
        .expect("offered profile accepts");
}
