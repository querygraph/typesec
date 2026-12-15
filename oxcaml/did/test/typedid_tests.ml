(* did/tests/typedid.rs *)

open Typesec_did
open Common

let profiled body = body |> Message.with_claim "org" "acme" |> Message.with_claim "agent_id" "agent:support" |> Message.with_claim "purpose" "support"
let default () = Typedid.ed25519_x25519_chacha20 ()

let request ?(mode = Typedid.Send) ?(profiles = [ default () ]) ~id ~from ~to_ ~conversation_id body payload : Adapter.wrap_request =
  { id; from; to_; conversation_id; mode; body; payload; local_profiles = profiles; remote_profiles = profiles }

let negotiates () =
  let p = [ default () ] in
  let s = ok "negotiate" (Typedid.negotiate p p ~protocol:"a2a" Request_reply) in
  Check.eq_str "id" ~expected:"typedid/v1/x25519-chacha20poly1305-ed25519" s.n_id;
  is_err "smtp" (( = ) Did_error.No_compatible_typedid_profile) (Typedid.negotiate p p ~protocol:"smtp" Send)

let strictest_cap () =
  let local = { (default ()) with max_payload_bytes = Some 1024; required_claims = [ "local_claim" ] } in
  let remote = { (default ()) with max_payload_bytes = Some 128; required_claims = [ "remote_claim" ] } in
  let s = ok "negotiate" (Typedid.negotiate [ local ] [ remote ] ~protocol:"https" Request_reply) in
  Check.check "cap" (s.n_max_payload_bytes = Some 128);
  Check.check "claims" (s.n_required_claims = [ "local_claim"; "remote_claim" ]);
  Check.check "actions" (List.mem "agent:message" s.n_policy_actions)

let wrap_rejects () =
  let alice, agent, resolver, keys = fixture () in
  is_err "claims" (function Did_error.Missing_required_claim _ -> true | _ -> false)
    (Adapter.wrap Adapter.a2a (request ~id:"missing-claims" ~from:alice ~to_:agent ~conversation_id:"task/claims" (Message.agent_message "room/test" ~privacy:"internal") "payload") resolver keys);
  let body = { (profiled (Message.agent_message "room/test" ~privacy:"internal")) with action = "memory:forget" } in
  is_err "action" (function Did_error.Action_not_negotiated _ -> true | _ -> false)
    (Adapter.wrap Adapter.a2a (request ~id:"bad-action" ~from:alice ~to_:agent ~conversation_id:"task/action" body "payload") resolver keys)

let shared_replay () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let e = ok "seal" (Seal.prompt "shared-replay" ~from:alice ~to_:agent (Message.infer_prompt "prompt/shared") "payload" resolver keys) in
  let replay = Replay.in_memory () in
  let gw () = Gateway.(did_gateway resolver keys agent |> with_replay_store replay) in
  ignore (ok "first" (Gateway.open_prompt (gw ()) e));
  is_err "second" (function Did_error.Replayed _ -> true | _ -> false) (Gateway.open_prompt (gw ()) e)

let a2a_payload = {|{"jsonrpc":"2.0","method":"message/send","params":{"text":"triage case"}}|}

let adapter_wraps_and_opens () =
  let alice, agent, resolver, keys = fixture () in
  let e =
    ok "wrap"
      (Adapter.wrap Adapter.a2a
         (request ~mode:Request_reply ~id:"a2a-msg-1" ~from:alice ~to_:agent ~conversation_id:"task/a2a-123"
            (profiled (Message.agent_delegate "room/acme-support" ~privacy:"secret")) a2a_payload)
         resolver keys)
  in
  Check.eq_str "content type" ~expected:"application/vnd.typedid.envelope+json" (Adapter.content_type Adapter.a2a);
  Check.eq_str "type" ~expected:"https://typesec.dev/did/message/v1/typedid" e.message_type;
  Check.eq_str "protocol" ~expected:"a2a" (Option.get e.typedid).protocol;
  Check.check "ciphertext" (e.ciphertext <> a2a_payload);
  let v = ok "open" (Gateway.open_message (Gateway.typedid_gateway resolver keys agent) e) in
  Check.check "subject" (Did.equal (Gateway.subject v) alice);
  Check.eq_str "conversation" ~expected:"task/a2a-123" (Gateway.conversation v).conversation_id;
  Check.eq_str "action" ~expected:"agent:delegate" (Gateway.body v).action;
  let subject = Did.as_str (Gateway.subject v) in
  let read = mint_read (agent_policy subject) subject (Gateway.resource v) in
  Check.check "payload" (Typesec.Secure_value.(reveal read_sensitive_sensitive read (Gateway.payload v)) = Ok a2a_payload)

let wrap_payload_cap () =
  let alice, agent, resolver, keys = fixture () in
  let small = { (default ()) with max_payload_bytes = Some 8 } in
  is_err "cap" (function Did_error.Payload_too_large { max = 8; _ } -> true | _ -> false)
    (Adapter.wrap Adapter.a2a
       (request ~profiles:[ small ] ~mode:Request_reply ~id:"a2a-too-big" ~from:alice ~to_:agent ~conversation_id:"task/a2a-456"
          (profiled (Message.agent_delegate "room/acme-support" ~privacy:"secret")) "this payload is nine+ bytes")
       resolver keys)

let attestation () =
  let alice, agent, resolver, keys = ed25519_fixture () in
  let conv = Typedid.conversation "conversation-1" Request_reply ~profile:(default ()).id ~protocol:"a2a" |> Typedid.with_expires_at (Int64.add (now ()) 300L) in
  let e = ok "seal" (Seal.typedid "typedid-attestation-1" ~from:alice ~to_:agent (Message.agent_message "lakecat:table:events" ~privacy:"internal" |> Message.with_claim "purpose" "research") conv "secret payload" resolver keys) in
  let v = ok "open" (Gateway.open_message (Gateway.typedid_gateway resolver keys agent) e) in
  let a = Gateway.attestation v in
  Check.check "subject" (Did.equal a.a_subject alice);
  Check.eq_str "id" ~expected:"typedid-attestation-1" a.envelope_id;
  Check.eq_str "action" ~expected:"agent:message" a.a_action;
  Check.eq_str "resource" ~expected:"lakecat:table:events" a.a_resource;
  Check.eq_str "privacy" ~expected:"internal" a.a_privacy;
  Check.check "claim" (List.assoc_opt "purpose" a.a_claims = Some "research");
  Check.eq_str "protocol" ~expected:"a2a" a.protocol;
  Check.check "mode" (a.mode = Request_reply);
  let c = Gateway.verified_context v in
  Check.check "ctx purpose" (Gateway.Context.purpose c = Some "research");
  let expected = Crypto.u64_min (Option.get (Option.get e.typedid).expires_at) e.expires_time in
  Check.check "expiry" (Gateway.Context.effective_expires_at c = expected);
  Check.eq_str "digest" ~expected:a.envelope_digest (Gateway.Context.request_digest c);
  Check.check "equal" (Gateway.Context.attestation c = a);
  let s = Gateway.attestation_to_json a in
  Check.check "no plaintext" (not (Check.contains ~haystack:s ~needle:"secret payload"));
  Check.check "no signature" (not (Check.contains ~haystack:s ~needle:e.signature))

let reply_bound () =
  let alice, agent, resolver, keys = fixture () in
  let conv = Typedid.conversation "room/acme-support" Request_reply ~profile:(default ()).id ~protocol:"band" in
  let req = ok "seal" (Seal.typedid "band-room-msg-1" ~from:alice ~to_:agent (Message.agent_message "room/acme-support" ~privacy:"secret") conv "please coordinate with the support agent" resolver keys) in
  let req_ref = Envelope.reference req in
  let v = ok "open" (Gateway.open_message (Gateway.typedid_gateway resolver keys agent) req) in
  let reply = ok "reply" (Seal.typedid_reply "band-room-reply-1" ~from:agent ~to_:alice v "support agent accepted the handoff" resolver keys) in
  Check.eq_str "protocol" ~expected:"band" (Option.get reply.typedid).protocol;
  Check.check "reply_to" (reply.body.reply_to = Some req_ref);
  let opened = ok "open reply" (Gateway.open_message (Gateway.typedid_gateway resolver keys alice) reply) in
  Check.check "subject" (Did.equal (Gateway.subject opened) agent)

let signature_covers_conversation () =
  let alice, agent, resolver, keys = fixture () in
  let conv = Typedid.conversation "session/editor-1" Send ~profile:(default ()).id ~protocol:"acp" in
  let e = ok "seal" (Seal.typedid "acp-session-msg-1" ~from:alice ~to_:agent (Message.agent_message "room/acme-support" ~privacy:"secret") conv "review this private diff" resolver keys) in
  let e = { e with typedid = Some { conv with protocol = "band" } } in
  is_err "sig" (( = ) Did_error.Invalid_signature) (Gateway.open_message (Gateway.typedid_gateway resolver keys agent) e)

let gateway_enforces_profiles () =
  let alice, agent, resolver, keys = fixture () in
  let loose = default () in
  let e =
    ok "wrap"
      (Adapter.wrap Adapter.a2a
         (request ~mode:Request_reply ~id:"a2a-profile" ~from:alice ~to_:agent ~conversation_id:"task/profile"
            (profiled (Message.agent_delegate "room/acme" ~privacy:"secret")) {|{"text":"a payload larger than eight bytes"}|})
         resolver keys)
  in
  let gw p = Gateway.(typedid_gateway resolver keys agent |> with_profiles [ p ]) in
  is_err "cap" (function Did_error.Payload_too_large { max = 8; _ } -> true | _ -> false) (Gateway.open_message (gw { loose with max_payload_bytes = Some 8 }) e);
  is_err "actions" (function Did_error.Action_not_negotiated _ -> true | _ -> false) (Gateway.open_message (gw { loose with policy_actions = [] }) e);
  is_err "claims" (( = ) (Did_error.Missing_required_claim "tenant")) (Gateway.open_message (gw { loose with required_claims = loose.required_claims @ [ "tenant" ] }) e);
  is_err "other" (function Did_error.Profile_not_offered _ -> true | _ -> false) (Gateway.open_message (gw { loose with id = "some-other-profile" }) e);
  is_err "mode" (( = ) (Did_error.Profile_not_offered (loose.id ^ " over a2a"))) (Gateway.open_message (gw { loose with modes = [ Send ] }) e);
  ignore (ok "accepts" (Gateway.open_message (gw loose) e))

let tests =
  [
    ("typedid_profile_negotiates_on_protocol_and_mode", negotiates);
    ("typedid_negotiation_uses_strictest_cap_and_combines_obligations", strictest_cap);
    ("typedid_wrap_rejects_missing_claims_and_unnegotiated_actions", wrap_rejects);
    ("shared_replay_store_rejects_replay_across_gateway_instances", shared_replay);
    ("typedid_adapter_wraps_and_gateway_opens_opaque_payload", adapter_wraps_and_opens);
    ("typedid_wrap_enforces_negotiated_payload_cap", wrap_payload_cap);
    ("typedid_verified_message_exposes_audit_safe_attestation", attestation);
    ("typedid_reply_is_bound_to_request_envelope", reply_bound);
    ("typedid_signature_covers_conversation_metadata", signature_covers_conversation);
    ("gateway_enforces_offered_profile_obligations", gateway_enforces_profiles);
  ]
