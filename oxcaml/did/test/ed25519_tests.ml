(* did/tests/ed25519.rs *)

open Typesec_did
open Common

let roundtrip () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let e = ok "seal" (Seal.prompt "msg-ed-1" ~from:alice ~to_:agent (Message.infer_prompt "prompt/session/ed") "confidential prompt over real crypto" resolver keys) in
  Check.check "ciphertext" (e.ciphertext <> "confidential prompt over real crypto");
  let v = ok "open" (Gateway.open_prompt (Gateway.did_gateway resolver keys agent) e) in
  Check.check "subject" (Did.equal (Gateway.prompt_subject v) alice);
  let read = mint_read allow_all (Did.as_str alice) (Gateway.prompt_resource v) in
  Check.check "reveal" (reveal_prompt read v = Ok "confidential prompt over real crypto")

let ed_prompt () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let e = ok "seal" (Seal.prompt "msg-ed-guard" ~from:alice ~to_:agent (Message.infer_prompt "prompt/session/ed") "guarded payload" resolver keys) in
  (alice, agent, resolver, keys, e)

let tampered () =
  let _, agent, resolver, keys, e = ed_prompt () in
  is_err "sig" (( = ) Did_error.Invalid_signature)
    (Gateway.open_prompt (Gateway.did_gateway resolver keys agent) { e with body = { e.body with resource = "prompt/session/other" } })

let not_forgeable () =
  let alice, _, resolver, _ = ed25519_fixture () in
  let doc = ok "doc" (resolver.resolve alice) in
  let auth = List.hd doc.verification_method in
  let attacker = Ed25519_store.(create () |> with_key alice (Ed25519_key.from_seed "attacker") |> as_key_store) in
  let forged = ok "sign" (attacker.sign alice "message") in
  let honest = Ed25519_store.(as_key_store (create ())) in
  is_err "forged" (( = ) Did_error.Invalid_signature) (honest.verify auth "message" forged)

let rotation () =
  let alice = web "alice.example" and agent = web "agent.example" in
  let store = Ed25519_store.(create () |> with_key alice (Ed25519_key.from_seed "alice-v1") |> with_key agent (Ed25519_key.from_seed "agent-v1")) in
  let keys = Ed25519_store.as_key_store store in
  let resolver_v1 = Document.static_resolver [ ok "a" (Ed25519_store.document store alice); ok "b" (Ed25519_store.document store agent) ] in
  let old = ok "old" (Seal.prompt "msg-rot-1" ~from:alice ~to_:agent (Message.infer_prompt "prompt/session/rot") "old in-flight payload" resolver_v1 keys) in
  Check.eq_str "kid" ~expected:(Did.as_str alice ^ "#key-1") old.kid;
  Check.check "rotate alice" (Ed25519_store.rotate_key store alice (Ed25519_key.from_seed "alice-v2") = Ok 2L);
  Check.check "rotate agent" (Ed25519_store.rotate_key store agent (Ed25519_key.from_seed "agent-v2") = Ok 2L);
  Check.check "active" (Ed25519_store.active_key_version store alice = Ok 2L);
  let resolver_v2 = Document.static_resolver [ ok "a" (Ed25519_store.document store alice); ok "b" (Ed25519_store.document store agent) ] in
  let alice_doc = ok "doc" (resolver_v2.resolve alice) in
  Check.eq_str "auth[0]" ~expected:(Did.as_str alice ^ "#key-signing-v2") (List.hd alice_doc.authentication);
  Check.check "previous"
    ((List.find (fun (m : Document.verification_method) -> m.id = old.kid) alice_doc.verification_method).key_status = Some "previous");
  let gw = Gateway.did_gateway resolver_v2 (Ed25519_store.as_key_store (Ed25519_store.copy store)) agent in
  let v = ok "old opens" (Gateway.open_prompt gw old) in
  Check.eq_str "resource" ~expected:"prompt/session/rot" (Typesec.Resource.id (Gateway.prompt_resource v));
  let fresh = ok "new" (Seal.prompt "msg-rot-2" ~from:alice ~to_:(web "agent.example") (Message.infer_prompt "prompt/session/rot-new") "new payload" resolver_v2 keys) in
  Check.eq_str "new kid" ~expected:(Did.as_str alice ^ "#key-signing-v2") fresh.kid

let retired () =
  let alice = web "alice-retired.example" and agent = web "agent-retired.example" in
  let store = Ed25519_store.(create () |> with_key alice (Ed25519_key.from_seed "alice-retired-v1") |> with_key agent (Ed25519_key.from_seed "agent-retired-v1")) in
  let keys = Ed25519_store.as_key_store store in
  let resolver_v1 = Document.static_resolver [ ok "a" (Ed25519_store.document store alice); ok "b" (Ed25519_store.document store agent) ] in
  let e = ok "seal" (Seal.prompt "msg-retired-1" ~from:alice ~to_:agent (Message.infer_prompt "prompt/session/retired") "payload" resolver_v1 keys) in
  let old_method = ok "method" (Document.authentication_key (ok "doc" (resolver_v1.resolve alice)) e.kid) in
  ignore (ok "rotate" (Ed25519_store.rotate_key store alice (Ed25519_key.from_seed "alice-retired-v2")));
  ignore (ok "retire" (Ed25519_store.retire_key store alice 1L));
  is_err "retired" (( = ) (Did_error.Retired_key old_method.id)) (keys.verify old_method (Envelope.signing_input e) e.signature);
  let rotated = ok "doc" (Ed25519_store.document store alice) in
  Check.check "omitted" (not (List.mem e.kid rotated.authentication))

let aead_aad () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let pub d = ok "pk" (Result.bind (resolver.resolve d) (fun doc -> Result.bind (Document.key_agreement_key doc) Document.public_key)) in
  let nonce = String.make 12 '\007' in
  let ct = ok "enc" (keys.encrypt_for ~sender:alice ~recipient_public:(pub agent) ~plaintext:"secret payload" ~nonce ~aad:"context-one") in
  Check.check "match" (keys.decrypt_for ~recipient:agent ~sender_public:(pub alice) ~nonce ~ciphertext_hex:ct ~aad:"context-one" = Ok "secret payload");
  is_err "aad" (( = ) Did_error.Decryption_failed) (keys.decrypt_for ~recipient:agent ~sender_public:(pub alice) ~nonce ~ciphertext_hex:ct ~aad:"context-two")

let gw_open (_, agent, resolver, keys, _) e = Gateway.open_prompt (Gateway.did_gateway resolver keys agent) e

let expired () =
  let ((_, _, _, _, e) as f) = ed_prompt () in
  is_err "expired" (( = ) Did_error.Expired) (gw_open f { e with expires_time = 1L })

let wrong_recipient () =
  let _, _, resolver, keys, e = ed_prompt () in
  let eve = Did.key (Ed25519_key.signing_public (Ed25519_key.from_seed "eve-ed25519")) in
  is_err "recipient" (function Did_error.Wrong_recipient _ -> true | _ -> false) (Gateway.open_prompt (Gateway.did_gateway resolver keys eve) e)

let future_dated () =
  let ((_, _, _, _, e) as f) = ed_prompt () in
  is_err "future" (function Did_error.Not_yet_valid _ -> true | _ -> false) (gw_open f { e with created_time = -1L })

let replayed () =
  let _, agent, resolver, keys, e = ed_prompt () in
  let gw = Gateway.did_gateway resolver keys agent in
  ignore (ok "first" (Gateway.open_prompt gw e));
  is_err "replay" (function Did_error.Replayed _ -> true | _ -> false) (Gateway.open_prompt gw e)

let rotation_errors () =
  let alice, _, _, store = ed25519_fixture_store () in
  let active = ok "active" (Ed25519_store.active_key_version store alice) in
  is_err "active" (function Did_error.Cannot_retire_active_key _ -> true | _ -> false) (Ed25519_store.retire_key store alice active);
  ignore (ok "rotate" (Ed25519_store.rotate_key store alice (Ed25519_key.from_seed "alice-ed25519-v2")));
  is_err "unknown" (function Did_error.Missing_key_version _ -> true | _ -> false) (Ed25519_store.retire_key store alice 99L)

let recased () =
  let _, agent, resolver, keys, e = ed_prompt () in
  let gw = Gateway.did_gateway resolver keys agent in
  ignore (ok "first" (Gateway.open_prompt gw e));
  let upper = String.uppercase_ascii e.signature in
  Check.check "differs" (upper <> e.signature);
  is_err "signature" (( = ) Did_error.Invalid_hex) (Gateway.open_prompt gw { e with signature = upper });
  is_err "nonce" (( = ) Did_error.Invalid_hex) (Gateway.open_prompt gw { e with nonce = String.uppercase_ascii e.nonce })

let overlong () =
  let ((_, _, _, _, e) as f) = ed_prompt () in
  is_err "lifetime" (function Did_error.Lifetime_too_long _ -> true | _ -> false) (gw_open f { e with expires_time = -1L })

let tests =
  [
    ("ed25519_envelope_roundtrip", roundtrip);
    ("ed25519_rejects_tampered_envelope", tampered);
    ("ed25519_signature_is_not_forgeable_from_public_key", not_forgeable);
    ("ed25519_rotation_keeps_old_envelopes_until_retired", rotation);
    ("ed25519_retired_key_rejects_old_signatures", retired);
    ("ed25519_aead_rejects_wrong_associated_data", aead_aad);
    ("ed25519_rejects_expired_envelope", expired);
    ("ed25519_rejects_wrong_recipient", wrong_recipient);
    ("ed25519_rejects_future_dated_envelope", future_dated);
    ("ed25519_rejects_replayed_envelope", replayed);
    ("ed25519_keystore_rotation_error_paths", rotation_errors);
    ("ed25519_rejects_recased_signature_replay", recased);
    ("ed25519_rejects_overlong_lifetime", overlong);
  ]
