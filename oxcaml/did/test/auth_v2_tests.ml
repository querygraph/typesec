(* did/tests/auth_v2.rs, context.rs, message_type.rs *)

open Typesec_did
open Common

let profile_id () = (Typedid.ed25519_x25519_chacha20 ()).id
let conv expires = Typedid.conversation "conversation/auth-v2" Request_reply ~profile:(profile_id ()) ~protocol:"a2a" |> Typedid.with_expires_at expires
let typedid_gw resolver keys agent = Gateway.typedid_gateway resolver keys agent

let signed_claim_envelope () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let body = Message.agent_delegate "memory/acme/research" ~privacy:"sensitive" |> Message.with_claim "org" "acme" |> Message.with_claim "purpose" "research" in
  let e = ok "seal" (Seal.typedid "claim-tamper" ~from:alice ~to_:agent body (conv (Int64.add (now ()) 120L)) "protected request" resolver keys) in
  (e, agent, resolver, keys)

let assert_invalid_signature (e : Envelope.t) agent resolver keys =
  is_err "signature" (( = ) Did_error.Invalid_signature) (Gateway.open_message (typedid_gw resolver keys agent) e)

let with_body (e : Envelope.t) body = { e with body }

let adding_claim () =
  let e, agent, resolver, keys = signed_claim_envelope () in
  assert_invalid_signature (with_body e (Message.with_claim "role" "admin" e.body)) agent resolver keys

let removing_claim () =
  let e, agent, resolver, keys = signed_claim_envelope () in
  assert_invalid_signature (with_body e { e.body with claims = List.remove_assoc "purpose" e.body.claims }) agent resolver keys

let changing_claim () =
  let e, agent, resolver, keys = signed_claim_envelope () in
  assert_invalid_signature (with_body e (Message.with_claim "purpose" "marketing" e.body)) agent resolver keys

let read_file name = In_channel.with_open_bin (Filename.concat "fixtures" name) In_channel.input_all

let golden () =
  let v = Result.get_ok (Typesec.Json.parse (read_file "did-envelope-auth-v2.json")) in
  let env = ok "decode" (Result.map_error (fun m -> Did_error.Http m) (Envelope.of_json (Typesec.Json.to_string (Option.get (Typesec.Json.get "envelope" v))))) in
  (env, v)

let claim_order_is_canonical () =
  let e, _ = golden () in
  let base = { e.body with claims = [] } in
  let left = with_body e (base |> Message.with_claim "zeta" "last" |> Message.with_claim "alpha" "first") in
  let right = with_body e (base |> Message.with_claim "alpha" "first" |> Message.with_claim "zeta" "last") in
  Check.check "canonical" (Envelope.associated_data left = Envelope.associated_data right)

let length_framing () =
  let e, _ = golden () in
  let left = { e with id = "field-one\nfield-two"; message_type = "field-three" } in
  let right = { e with id = "field-one"; message_type = "field-two\nfield-three" } in
  Check.check "framed" (Envelope.associated_data left <> Envelope.associated_data right)

let versioned_prompt () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let e = ok "seal" (Seal.prompt "auth-version" ~from:alice ~to_:agent (Message.infer_prompt "prompt/auth-version") "payload" resolver keys) in
  (e, Gateway.did_gateway resolver keys agent)

let missing_auth_version () =
  let e, gw = versioned_prompt () in
  (* serde `default`: an absent authVersion decodes as "" *)
  let v = Result.get_ok (Typesec.Json.parse (Envelope.to_json e)) in
  let v = match v with Typesec.Json.Object f -> Typesec.Json.Object (List.remove_assoc "authVersion" f) | v -> v in
  let legacy = Result.get_ok (Envelope.of_json (Typesec.Json.to_string v)) in
  is_err "missing" (( = ) Did_error.Missing_envelope_auth_version) (Gateway.open_prompt gw legacy)

let downgrade () =
  List.iter
    (fun v ->
      let e, gw = versioned_prompt () in
      is_err v (( = ) (Did_error.Unsupported_envelope_auth_version v)) (Gateway.open_prompt gw { e with auth_version = v }))
    [ "typesec.did-envelope-auth.v1"; "typesec.did-envelope-auth.v3" ]

let is_canonical_sha256 v =
  String.length v = 71 && String.sub v 0 7 = "sha256:" && Crypto.is_canonical_hex (String.sub v 7 64)

let verified_context_metadata () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let body = Message.agent_delegate "memory/acme/research" ~privacy:"sensitive" |> Message.with_claim "purpose" "research" in
  let e = ok "seal" (Seal.typedid "verified-accessors" ~from:alice ~to_:agent body (conv (Int64.add (now ()) 120L)) "secret request body" resolver keys) in
  let v = ok "open" (Gateway.open_message (typedid_gw resolver keys agent) e) in
  let c = Gateway.verified_context v in
  Check.check "subject" (Did.equal (Gateway.Context.subject c) alice);
  Check.eq_str "action" ~expected:"agent:delegate" (Gateway.Context.action c);
  Check.eq_str "resource" ~expected:"memory/acme/research" (Gateway.Context.resource c);
  Check.eq_str "privacy" ~expected:"sensitive" (Gateway.Context.privacy c);
  Check.check "purpose" (Gateway.Context.purpose c = Some "research");
  Check.eq_str "digest" ~expected:(Envelope.reference e).digest (Gateway.Context.request_digest c);
  Check.check "canonical" (is_canonical_sha256 (Gateway.Context.request_digest c));
  Check.check "expiry" (Gateway.Context.effective_expires_at c = Gateway.effective_expires_at v);
  let s = Gateway.attestation_to_json (Gateway.Context.attestation c) in
  Check.check "no plaintext" (not (Check.contains ~haystack:s ~needle:"secret request body"));
  Check.check "no signature" (not (Check.contains ~haystack:s ~needle:e.signature))

let expired_conversation () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let e = ok "seal" (Seal.typedid "expired-conversation" ~from:alice ~to_:agent (Message.agent_message "room/expired" ~privacy:"internal") (conv (Crypto.saturating_sub (now ()) 1L)) "payload" resolver keys) in
  is_err "expired" (( = ) Did_error.Expired) (Gateway.open_message (typedid_gw resolver keys agent) e)

let effective_expiry () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let ce = Int64.add (now ()) 90L in
  let b = ok "seal" (Seal.typedid "bounded-conversation" ~from:alice ~to_:agent (Message.agent_message "room/bounded" ~privacy:"internal") (conv ce) "payload" resolver keys) in
  let expected = Crypto.u64_min ce b.expires_time in
  let v = ok "open" (Gateway.open_message (typedid_gw resolver keys agent) b) in
  Check.check "effective" (Gateway.effective_expires_at v = expected);
  Check.check "context" (Gateway.Context.effective_expires_at (Gateway.verified_context v) = expected);
  Check.check "attestation" ((Gateway.attestation v).expires_at = Some expected);
  let o = ok "seal" (Seal.typedid "outer-bounded-conversation" ~from:alice ~to_:agent (Message.agent_message "room/outer-bounded" ~privacy:"internal") (conv (Int64.add (now ()) 600L)) "payload" resolver keys) in
  let v = ok "open" (Gateway.open_message (typedid_gw resolver keys agent) o) in
  Check.check "outer" (Gateway.effective_expires_at v = o.expires_time);
  Check.check "outer attestation" ((Gateway.attestation v).expires_at = Some o.expires_time)

let sha256 s = "sha256:" ^ Crypto.hex_encode (Typesec_crypto.Sha256.digest s)

let golden_fixture () =
  let e, v = golden () in
  let get k = Option.get (Typesec.Json.get_string k v) in
  Check.eq_str "header" ~expected:(get "authenticatedHeaderSha256") (sha256 (Envelope.associated_data e));
  Check.eq_str "signature" ~expected:(get "signatureTranscriptSha256") (sha256 (Envelope.signing_input e));
  let r = Envelope.reference e in
  Check.eq_str "ref id" ~expected:(get "referenceId") r.ref_id;
  Check.eq_str "ref digest" ~expected:(get "referenceDigest") r.digest;
  Check.check "canonical" (is_canonical_sha256 r.digest)

(* context.rs *)
let borrowed_claims () =
  let e, agent, resolver, keys = signed_claim_envelope () in
  let v = ok "open" (Gateway.open_message (typedid_gw resolver keys agent) e) in
  let c = Gateway.verified_context v in
  Check.check "same map" (Gateway.Context.claims c == (Gateway.body v).claims);
  Check.check "order" (Gateway.Context.claims c = [ ("org", "acme"); ("purpose", "research") ]);
  Check.check "claim" (Gateway.Context.claim c "purpose" = Some "research")

(* message_type.rs *)
let did_gateway_rejects_typedid () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let e = ok "seal" (Seal.typedid "cross-protocol-typedid" ~from:alice ~to_:agent (Message.agent_message "room/cross-protocol" ~privacy:"internal") (Typedid.conversation "conversation/cross-protocol" Send ~profile:(profile_id ()) ~protocol:"a2a") "\xff" resolver keys) in
  let replay = Replay.in_memory () in
  let gw () = Gateway.(did_gateway resolver keys agent |> with_replay_store replay) in
  is_err "bad sig" (( = ) Did_error.Invalid_signature) (Gateway.open_prompt (gw ()) { e with signature = "00" });
  is_err "type" (( = ) (Did_error.Unexpected_message_type { expected = "prompt or reply"; actual = Envelope.typedid_message_type })) (Gateway.open_prompt (gw ()) e);
  ignore (ok "not consumed" (Gateway.open_message Gateway.(typedid_gateway resolver keys agent |> typedid_with_replay_store replay) e))

let typedid_gateway_rejects_prompt () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let e = ok "seal" (Seal.prompt "cross-protocol-prompt" ~from:alice ~to_:agent (Message.infer_prompt "prompt/cross-protocol") "signed prompt" resolver keys) in
  let replay = Replay.in_memory () in
  is_err "type" (( = ) (Did_error.Unexpected_message_type { expected = "TypeDID"; actual = Envelope.prompt_message_type }))
    (Gateway.open_message Gateway.(typedid_gateway resolver keys agent |> typedid_with_replay_store replay) e);
  ignore (ok "not consumed" (Gateway.open_prompt Gateway.(did_gateway resolver keys agent |> with_replay_store replay) e))

let tests =
  [
    ("adding_a_claim_breaks_authentication", adding_claim);
    ("removing_a_claim_breaks_authentication", removing_claim);
    ("changing_a_claim_breaks_authentication", changing_claim);
    ("claim_order_is_canonical", claim_order_is_canonical);
    ("length_framing_disambiguates_delimiters", length_framing);
    ("missing_legacy_auth_version_fails_closed", missing_auth_version);
    ("authentication_version_downgrade_fails_closed", downgrade);
    ("verified_context_exposes_only_authenticated_policy_metadata", verified_context_metadata);
    ("expired_conversation_is_rejected", expired_conversation);
    ("effective_expiry_uses_earliest_authenticated_bound", effective_expiry);
    ("canonical_transcript_and_reference_match_golden_fixture", golden_fixture);
    ("verified_context_borrows_the_authenticated_claim_map", borrowed_claims);
    ("did_gateway_rejects_a_signed_typedid_envelope_without_consuming_replay", did_gateway_rejects_typedid);
    ("typedid_gateway_rejects_a_signed_prompt_without_consuming_replay", typedid_gateway_rejects_prompt);
  ]
