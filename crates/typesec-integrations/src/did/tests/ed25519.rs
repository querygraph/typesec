use std::sync::Arc;

use typesec_core::{
    Capability, Resource, permissions::CanReadSensitive, policy::mint_capability,
    resource::GenericResource,
};

use super::super::*;
use super::common::*;

#[test]
fn ed25519_envelope_roundtrip() {
    let (alice, agent, resolver, keys) = ed25519_fixture();
    let envelope = DidEnvelope::prompt(
        "msg-ed-1",
        alice.clone(),
        agent.clone(),
        DidMessageBody::infer_prompt("prompt/session/ed"),
        "confidential prompt over real crypto",
        &resolver,
        &keys,
    )
    .expect("envelope");
    assert_ne!(envelope.ciphertext, "confidential prompt over real crypto");

    let gateway = DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    let verified = gateway.open_prompt(&envelope).expect("verified prompt");
    assert_eq!(verified.subject(), &alice);

    let cap: Capability<CanReadSensitive, GenericResource> = mint_capability(
        &AllowAllForTest,
        verified.subject().as_str(),
        verified.resource(),
    )
    .expect("read cap");
    assert_eq!(
        verified
            .prompt()
            .clone()
            .reveal(&cap)
            .expect("matching resource"),
        "confidential prompt over real crypto"
    );
}

#[test]
fn ed25519_rejects_tampered_envelope() {
    let (alice, agent, resolver, keys) = ed25519_fixture();
    let mut envelope = DidEnvelope::prompt(
        "msg-ed-2",
        alice,
        agent.clone(),
        DidMessageBody::infer_prompt("prompt/session/ed"),
        "payload",
        &resolver,
        &keys,
    )
    .expect("envelope");
    envelope.body.resource = "prompt/session/other".to_owned();

    let gateway = DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    assert!(matches!(
        gateway.open_prompt(&envelope),
        Err(DidError::InvalidSignature)
    ));
}

#[test]
fn ed25519_signature_is_not_forgeable_from_public_key() {
    // With the demo store, anyone holding the public key could mint a
    // valid signature. The Ed25519 store must not allow that.
    let (alice, _agent, resolver, _keys) = ed25519_fixture();
    let document = resolver.resolve(&alice).expect("document");
    let auth_method = &document.verification_method[0];

    // An attacker key store that does NOT hold alice's private key but
    // knows her public key cannot produce a signature that verifies.
    let attacker_key = Ed25519DidKey::from_seed(b"attacker");
    let attacker_store = Ed25519DidKeyStore::new().with_key(alice.clone(), attacker_key);
    let forged = attacker_store.sign(&alice, b"message").expect("sign");

    let honest_store = Ed25519DidKeyStore::new();
    assert!(matches!(
        honest_store.verify(auth_method, b"message", &forged),
        Err(DidError::InvalidSignature)
    ));
}

#[test]
fn ed25519_rotation_keeps_old_envelopes_until_retired() {
    let alice = Did::web("alice.example").expect("alice did");
    let agent = Did::web("agent.example").expect("agent did");
    let mut keys = Ed25519DidKeyStore::new()
        .with_key(alice.clone(), Ed25519DidKey::from_seed(b"alice-v1"))
        .with_key(agent.clone(), Ed25519DidKey::from_seed(b"agent-v1"));
    let resolver_v1 = StaticDidResolver::new()
        .with_document(keys.document(&alice).expect("alice v1 document"))
        .with_document(keys.document(&agent).expect("agent v1 document"));

    let old_envelope = DidEnvelope::prompt(
        "msg-rot-1",
        alice.clone(),
        agent.clone(),
        DidMessageBody::infer_prompt("prompt/session/rot"),
        "old in-flight payload",
        &resolver_v1,
        &keys,
    )
    .expect("old envelope");
    assert_eq!(old_envelope.kid, format!("{alice}#key-1"));

    assert_eq!(
        keys.rotate_key(&alice, Ed25519DidKey::from_seed(b"alice-v2"))
            .expect("rotate alice"),
        2
    );
    assert_eq!(
        keys.rotate_key(&agent, Ed25519DidKey::from_seed(b"agent-v2"))
            .expect("rotate agent"),
        2
    );
    assert_eq!(keys.active_key_version(&alice).expect("active alice"), 2);

    let resolver_v2 = StaticDidResolver::new()
        .with_document(keys.document(&alice).expect("alice v2 document"))
        .with_document(keys.document(&agent).expect("agent v2 document"));
    let alice_doc = resolver_v2.resolve(&alice).expect("alice document");
    assert_eq!(
        alice_doc.authentication[0],
        format!("{alice}#key-signing-v2")
    );
    assert_eq!(
        alice_doc
            .verification_method
            .iter()
            .find(|method| method.id == old_envelope.kid)
            .and_then(|method| method.key_status.as_deref()),
        Some("previous")
    );

    let gateway =
        DidMessageGateway::new(Arc::new(resolver_v2.clone()), Arc::new(keys.clone()), agent);
    let verified = gateway
        .open_prompt(&old_envelope)
        .expect("old envelope remains valid while previous key is advertised");
    assert_eq!(
        verified.resource().resource_id(),
        "prompt/session/rot",
        "old payload opened after sender and recipient rotation"
    );

    let new_envelope = DidEnvelope::prompt(
        "msg-rot-2",
        alice.clone(),
        Did::web("agent.example").expect("agent did"),
        DidMessageBody::infer_prompt("prompt/session/rot-new"),
        "new payload",
        &resolver_v2,
        &keys,
    )
    .expect("new envelope");
    assert_eq!(new_envelope.kid, format!("{alice}#key-signing-v2"));
}

#[test]
fn ed25519_retired_key_rejects_old_signatures() {
    let alice = Did::web("alice-retired.example").expect("alice did");
    let agent = Did::web("agent-retired.example").expect("agent did");
    let mut keys = Ed25519DidKeyStore::new()
        .with_key(alice.clone(), Ed25519DidKey::from_seed(b"alice-retired-v1"))
        .with_key(agent.clone(), Ed25519DidKey::from_seed(b"agent-retired-v1"));
    let resolver_v1 = StaticDidResolver::new()
        .with_document(keys.document(&alice).expect("alice v1 document"))
        .with_document(keys.document(&agent).expect("agent v1 document"));
    let envelope = DidEnvelope::prompt(
        "msg-retired-1",
        alice.clone(),
        agent.clone(),
        DidMessageBody::infer_prompt("prompt/session/retired"),
        "payload",
        &resolver_v1,
        &keys,
    )
    .expect("envelope");
    let old_method = resolver_v1
        .resolve(&alice)
        .expect("alice document")
        .authentication_key(&envelope.kid)
        .expect("old auth method")
        .clone();

    keys.rotate_key(&alice, Ed25519DidKey::from_seed(b"alice-retired-v2"))
        .expect("rotate alice");
    keys.retire_key(&alice, 1).expect("retire old alice key");

    assert!(matches!(
        keys.verify(&old_method, &envelope.signing_input(), &envelope.signature),
        Err(DidError::RetiredKey(method)) if method == old_method.id
    ));
    let rotated_doc = keys.document(&alice).expect("rotated alice document");
    assert!(
        !rotated_doc
            .authentication
            .iter()
            .any(|kid| kid == &envelope.kid)
    );
}

#[test]
fn ed25519_aead_rejects_wrong_associated_data() {
    let (alice, agent, resolver, keys) = ed25519_fixture();
    let alice_doc = resolver.resolve(&alice).expect("alice document");
    let alice_agreement = alice_doc
        .key_agreement_key()
        .expect("alice agreement key")
        .public_key()
        .expect("alice agreement public");
    let agent_doc = resolver.resolve(&agent).expect("agent document");
    let agent_agreement = agent_doc
        .key_agreement_key()
        .expect("agent agreement key")
        .public_key()
        .expect("agent agreement public");
    let nonce = [7u8; 12];

    // alice → agent, ciphertext bound to AAD "context-one".
    let ciphertext = keys
        .encrypt_for(
            &alice,
            &agent_agreement,
            b"secret payload",
            &nonce,
            b"context-one",
        )
        .expect("encrypt");

    // The matching AAD decrypts.
    assert_eq!(
        keys.decrypt_for(
            &agent,
            &alice_agreement,
            &nonce,
            &ciphertext,
            b"context-one"
        )
        .expect("decrypt with matching aad"),
        b"secret payload",
    );

    // A different AAD is rejected by the AEAD tag, even with the right keys/nonce.
    assert!(matches!(
        keys.decrypt_for(
            &agent,
            &alice_agreement,
            &nonce,
            &ciphertext,
            b"context-two"
        ),
        Err(DidError::DecryptionFailed)
    ));
}

// ── Gateway guard branches (real Ed25519 crypto) ──────────────────────────
// These exercise the expiry / recipient / future-dating / replay guards on the
// production crypto path; previously only the demo store covered replay.

fn ed25519_prompt() -> (Did, Did, StaticDidResolver, Ed25519DidKeyStore, DidEnvelope) {
    let (alice, agent, resolver, keys) = ed25519_fixture();
    let envelope = DidEnvelope::prompt(
        "msg-ed-guard",
        alice.clone(),
        agent.clone(),
        DidMessageBody::infer_prompt("prompt/session/ed"),
        "guarded payload",
        &resolver,
        &keys,
    )
    .expect("envelope");
    (alice, agent, resolver, keys, envelope)
}

#[test]
fn ed25519_rejects_expired_envelope() {
    let (_alice, agent, resolver, keys, mut envelope) = ed25519_prompt();
    envelope.expires_time = 1; // 1970 — long past.
    let gateway = DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    assert!(matches!(
        gateway.open_prompt(&envelope),
        Err(DidError::Expired)
    ));
}

#[test]
fn ed25519_rejects_wrong_recipient() {
    let (_alice, _agent, resolver, keys, envelope) = ed25519_prompt();
    // A gateway whose recipient is a third party not in the envelope's `to`.
    let eve = Did::key(Ed25519DidKey::from_seed(b"eve-ed25519").signing_public());
    let gateway = DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), eve);
    assert!(matches!(
        gateway.open_prompt(&envelope),
        Err(DidError::WrongRecipient(_))
    ));
}

#[test]
fn ed25519_rejects_future_dated_envelope() {
    let (_alice, agent, resolver, keys, mut envelope) = ed25519_prompt();
    envelope.created_time = u64::MAX; // implausibly far in the future.
    let gateway = DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    assert!(matches!(
        gateway.open_prompt(&envelope),
        Err(DidError::NotYetValid { .. })
    ));
}

#[test]
fn ed25519_rejects_replayed_envelope() {
    let (_alice, agent, resolver, keys, envelope) = ed25519_prompt();
    let gateway = DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    gateway.open_prompt(&envelope).expect("first open succeeds");
    assert!(matches!(
        gateway.open_prompt(&envelope),
        Err(DidError::Replayed(_))
    ));
}

#[test]
fn ed25519_keystore_rotation_error_paths() {
    let (alice, _agent, _resolver, mut keys) = ed25519_fixture();

    // Retiring the active key version is rejected.
    let active = keys.active_key_version(&alice).expect("active version");
    assert!(matches!(
        keys.retire_key(&alice, active),
        Err(DidError::CannotRetireActiveKey { .. })
    ));

    // Retiring an unknown version is rejected. Rotate first so a non-active
    // version exists, then ask for a version number that was never minted.
    keys.rotate_key(&alice, Ed25519DidKey::from_seed(b"alice-ed25519-v2"))
        .expect("rotate");
    assert!(matches!(
        keys.retire_key(&alice, 99),
        Err(DidError::MissingKeyVersion { .. })
    ));
}

#[test]
fn ed25519_rejects_recased_signature_replay() {
    // Hex decoding is case-insensitive: an uppercased signature verifies but
    // used to present a fresh replay key, so the envelope could be replayed.
    let (_alice, agent, resolver, keys, envelope) = ed25519_prompt();
    let gateway = DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    gateway.open_prompt(&envelope).expect("first open succeeds");
    let mut recased = envelope.clone();
    recased.signature = envelope.signature.to_ascii_uppercase();
    assert_ne!(recased.signature, envelope.signature);
    assert!(matches!(
        gateway.open_prompt(&recased),
        Err(DidError::InvalidHex)
    ));
    let mut recased_nonce = envelope.clone();
    recased_nonce.nonce = envelope.nonce.to_ascii_uppercase();
    assert!(matches!(
        gateway.open_prompt(&recased_nonce),
        Err(DidError::InvalidHex)
    ));
}

#[test]
fn ed25519_rejects_overlong_lifetime() {
    let (_alice, agent, resolver, keys, mut envelope) = ed25519_prompt();
    envelope.expires_time = u64::MAX;
    let gateway = DidMessageGateway::new(Arc::new(resolver), Arc::new(keys), agent);
    assert!(matches!(
        gateway.open_prompt(&envelope),
        Err(DidError::LifetimeTooLong { .. })
    ));
}
