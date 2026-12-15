(* did/tests/demo.rs and ollama.rs *)

open Typesec_did
open Common
module Json = Typesec.Json
module SV = Typesec.Secure_value

let ollama_url = "http://localhost:11434/api/chat"

let open_demo_prompt ?(id = "msg-1") ?(text = "private prompt") () =
  let alice, agent, resolver, keys = fixture () in
  let e = ok "seal" (Seal.prompt id ~from:alice ~to_:agent (Message.infer_prompt "prompt/session/123") text resolver keys) in
  let v = ok "open" (Gateway.open_prompt (Gateway.did_gateway resolver keys agent) e) in
  (alice, agent, resolver, keys, e, v)

let encrypted_prompt () =
  let alice, _, _, _, e, v = open_demo_prompt ~text:"summarize this confidential record" () in
  Check.check "ciphertext" (e.ciphertext <> "summarize this confidential record");
  Check.check "subject" (Did.equal (Gateway.prompt_subject v) alice);
  Check.eq_str "resource" ~expected:"prompt/session/123" (Typesec.Resource.id (Gateway.prompt_resource v));
  Check.eq_str "label" ~expected:"secret" (SV.label_name SV.secret);
  let subject = Did.as_str (Gateway.prompt_subject v) in
  let infer = mint_infer prompt_policy subject (Gateway.prompt_resource v) in
  let read = mint_read prompt_policy subject (Gateway.prompt_resource v) in
  Check.eq_str "infer resource" ~expected:"prompt/session/123" (Typesec.Capability.resource_id infer);
  Check.check "reveal" (reveal_prompt read v = Ok "summarize this confidential record")

let replayed () =
  let alice, agent, resolver, keys = fixture () in
  let e = ok "seal" (Seal.prompt "msg-replay" ~from:alice ~to_:agent (Message.infer_prompt "prompt/session/replay") "one-shot payload" resolver keys) in
  let gw = Gateway.did_gateway resolver keys agent in
  ignore (ok "first" (Gateway.open_prompt gw e));
  is_err "replay" (function Did_error.Replayed _ -> true | _ -> false) (Gateway.open_prompt gw e)

let caps v =
  let subject = Did.as_str (Gateway.prompt_subject v) in
  (mint_infer prompt_policy subject (Gateway.prompt_resource v), mint_read prompt_policy subject (Gateway.prompt_resource v))

let bound_reply () =
  let alice, agent, resolver, keys, e, v = open_demo_prompt () in
  let prompt_ref = Envelope.reference e in
  let infer, read = caps v in
  let http, _requests = Typesec_http.recording_client [ (ollama_url, Json.obj [ ("message", Json.obj [ ("content", Json.String "bound reply") ]) ]) ] in
  let client = Ollama.create ~http ~base_url:"http://localhost:11434" ~model:"llama3.2" () in
  let r = ok "bound" (Ollama.chat_verified_prompt_bound client v ~reply_from:agent resolver keys ~infer ~read) in
  Check.check "id" (String.length r.id > 9 && String.sub r.id 0 9 = "did:key:z");
  Check.eq_str "type" ~expected:"https://typesec.dev/did/message/v1/reply" r.message_type;
  Check.check "from" (Did.equal r.from agent);
  Check.check "to" (r.to_ = [ alice ]);
  Check.eq_str "resource" ~expected:"prompt/session/123" r.body.resource;
  Check.eq_str "privacy" ~expected:"secret" r.body.privacy;
  Check.check "reply_to" (r.body.reply_to = Some prompt_ref);
  Check.check "ciphertext" (r.ciphertext <> "bound reply");
  let opened = ok "open reply" (Gateway.open_prompt (Gateway.did_gateway resolver keys alice) r) in
  Check.check "subject" (Did.equal (Gateway.prompt_subject opened) r.from);
  Check.check "reveal" (reveal_prompt read opened = Ok "bound reply")

let reply_covers_reference () =
  let alice, agent, resolver, keys, _, v = open_demo_prompt () in
  let r = ok "reply" (Seal.reply (Did.key "reply-1") ~from:agent ~to_:alice (Seal.binding_for_prompt v) "bound reply" resolver keys) in
  let tampered = { r with body = { r.body with reply_to = Option.map (fun (x : Message.reference) -> { x with digest = "tampered" }) r.body.reply_to } } in
  is_err "sig" (( = ) Did_error.Invalid_signature) (Gateway.open_prompt (Gateway.did_gateway resolver keys alice) tampered)

let wrapped_passthrough () =
  let alice, agent, resolver, keys = fixture () in
  let e = ok "seal" (Seal.prompt "msg-1" ~from:alice ~to_:agent (Message.infer_prompt "prompt/session/123") "private prompt" resolver keys) in
  let http, requests = Typesec_http.recording_client [ (ollama_url, Json.obj [ ("message", Json.obj [ ("content", Json.String "ok") ]) ]) ] in
  let client = Ollama.create ~http ~base_url:"http://localhost:11434" ~model:"codata-did" () in
  ignore (ok "call" (Ollama.chat_wrapped_prompt client e));
  match requests () with
  | [ { body = Some b; _ } ] ->
      Check.check "ciphertext"
        (Option.bind (Json.get "did_envelope" b) (Json.get_string "ciphertext") = Some e.ciphertext)
  | _ -> Check.fail "one request expected"

let ollama_plaintext_after_caps () =
  let _, _, _, _, _, v = open_demo_prompt () in
  let infer, read = caps v in
  let http, requests = Typesec_http.recording_client [ (ollama_url, Json.obj [ ("message", Json.obj [ ("content", Json.String "ok") ]) ]) ] in
  let client = Ollama.create ~http ~base_url:"http://localhost:11434/" ~model:"llama3.2" () in
  let response = ok "call" (Ollama.chat_verified_prompt client v ~infer ~read) in
  Check.check "content" (Option.bind (Json.get "message" response) (Json.get_string "content") = Some "ok");
  match requests () with
  | [ { url; body = Some b; _ } ] ->
      Check.eq_str "url" ~expected:ollama_url url;
      let content =
        match Json.get "messages" b with Some (Json.Array (m :: _)) -> Json.get_string "content" m | _ -> None
      in
      Check.check "plaintext" (content = Some "private prompt")
  | _ -> Check.fail "one request expected"

let ollama_requires_content () =
  let _, _, _, _, _, v = open_demo_prompt ~id:"msg-missing-reply" () in
  let _, reply_from, resolver2, keys2 = fixture () in
  let infer, read = caps v in
  let http, _ = Typesec_http.recording_client [ (ollama_url, Json.obj []) ] in
  let client = Ollama.create ~http ~base_url:"http://localhost:11434" ~model:"llama3.2" () in
  is_err "missing" (( = ) Did_error.Missing_ollama_reply)
    (Ollama.chat_verified_prompt_bound client v ~reply_from resolver2 keys2 ~infer ~read)

let capability_must_cover () =
  let _, _, _, _, _, v = open_demo_prompt () in
  let other = Typesec.Resource.generic ~id:"prompt/other" ~kind:"did-prompt" in
  let read = mint_read allow_all "did:key:z616c696365" other in
  is_err "capability" (function Did_error.Capability _ -> true | _ -> false)
    (Result.map_error (fun e -> Did_error.Capability e) (reveal_prompt read v))

let tests =
  [
    ("encrypted_prompt_opens_as_secret_secure_value", encrypted_prompt);
    ("replayed_envelope_is_rejected", replayed);
    ("bound_ollama_reply_creates_signed_reply_envelope_for_prompt", bound_reply);
    ("reply_signature_covers_prompt_reference", reply_covers_reference);
    ("wrapped_prompt_passthrough_keeps_envelope", wrapped_passthrough);
    ("did_ollama_client_sends_plaintext_only_after_capabilities", ollama_plaintext_after_caps);
    ("did_ollama_bound_reply_requires_assistant_content", ollama_requires_content);
    ("capability_for_another_resource_cannot_reveal", capability_must_cover);
  ]
