(* # DID Messaging Example (OxCaml port of examples/did_messaging.rs)

   Demonstrates a DID-wrapped encrypted prompt flowing into Typesec:

   1. Build local DID documents for a sender and model gateway.
   2. Encrypt and sign a prompt envelope.
   3. Verify/decrypt it into a
      [(Secure_value.sensitive, string, Resource.generic) Secure_value.t].
   4. Mint [Perm.ai_infer] and [Perm.read_sensitive] capabilities.
   5. Send the revealed prompt to an Ollama-shaped HTTP endpoint.

   The example uses [Ed25519_store] (Ed25519 signatures, X25519 key
   agreement, ChaCha20-Poly1305 encryption) with mocked HTTP. It does not
   require a live Ollama server. *)

open Typesec
open Typesec_did

(* The Rust example propagates errors with [?] out of [main]. *)
let ok_did = function Ok v -> v | Error e -> failwith (Did_error.to_string e)
let ok_cap = function Ok v -> v | Error e -> failwith (Capability.error_to_string e)

(* [PromptPolicy]: only [allowed_subject] may infer over / read the one
   prompt session. *)
let prompt_policy ~allowed_subject : Policy.engine =
  Policy.of_fun (fun ~subject ~action ~resource _ctx ->
      if
        subject = allowed_subject
        && (action = "ai:infer" || action = "read_sensitive")
        && resource = "prompt/session/123"
      then Policy.Allow
      else Policy.Deny (Printf.sprintf "%s may not %s %s" subject action resource))

let () =
  print_endline "=== typesec DID Messaging Demo ===\n";

  (* Deterministic keys keep the demo reproducible; use
     [Ed25519_key.generate ()] for real deployments. *)
  let alice_key = Ed25519_key.from_seed "alice" in
  let gateway_key = Ed25519_key.from_seed "typesec-ollama-gateway" in

  let alice = Did.key (Ed25519_key.signing_public alice_key) in
  let gateway_did = Did.key (Ed25519_key.signing_public gateway_key) in

  let resolver =
    Document.static_resolver
      [ Ed25519_key.document alice_key alice; Ed25519_key.document gateway_key gateway_did ]
  in

  let key_store =
    Ed25519_store.create ()
    |> Ed25519_store.with_key alice alice_key
    |> Ed25519_store.with_key gateway_did gateway_key
  in
  let keys = Ed25519_store.as_key_store key_store in

  let envelope =
    ok_did
      (Seal.prompt "prompt-msg-1" ~from:alice ~to_:gateway_did
         (Message.infer_prompt "prompt/session/123")
         "Summarize this confidential report without exposing raw customer data." resolver keys)
  in

  Printf.printf "sender:     %s\n" (Did.as_str alice);
  Printf.printf "recipient:  %s\n" (Did.as_str gateway_did);
  Printf.printf "resource:   %s\n" envelope.body.resource;
  Printf.printf "ciphertext: %s...\n" (String.sub envelope.ciphertext 0 24);

  let gateway = Gateway.did_gateway resolver keys gateway_did in
  let verified = ok_did (Gateway.open_prompt gateway envelope) in
  Printf.printf "verified:   %s\n" (Did.as_str (Gateway.prompt_subject verified));

  let policy = prompt_policy ~allowed_subject:(Did.as_str alice) in
  let subject = Did.as_str (Gateway.prompt_subject verified) in
  let resource = Gateway.prompt_resource verified in
  (* The permission witness picks the capability type: [infer] has type
     [(Perm.ai_infer, Resource.generic) Capability.t], and passing it where
     [~read] is expected is a type error, as in Rust. *)
  let infer = ok_cap (Capability.mint_capability Perm.ai_infer policy ~subject resource) in
  let read = ok_cap (Capability.mint_capability Perm.read_sensitive policy ~subject resource) in
  Printf.printf "caps:       %s and %s on %s\n" (Perm.name Perm.ai_infer) (Perm.name Perm.read_sensitive)
    (Resource.id resource);

  let http, requests =
    Typesec_http.recording_client
      [
        ( "http://localhost:11434/api/chat",
          Json.obj
            [
              ( "message",
                Json.obj
                  [
                    ("role", Json.String "assistant");
                    ("content", Json.String "Confidential report summarized under Typesec policy.");
                  ] );
            ] );
      ]
  in
  let ollama = Ollama.create ~http ~base_url:"http://localhost:11434" ~model:"llama3.2" () in
  let reply =
    ok_did
      (Ollama.chat_verified_prompt_bound ollama verified ~reply_from:gateway_did resolver keys ~infer
         ~read)
  in

  Printf.printf "reply did:  %s\n" reply.id;
  Printf.printf "reply to:   %s\n"
    (match reply.body.reply_to with Some reference -> reference.ref_id | None -> "<missing>");
  Printf.printf "requests:   %d\n" (List.length (requests ()));
  print_endline "\n=== Demo complete ==="
