(* # TypeDID Agent Communications Example
   (OxCaml port of examples/typedid_agent_communications.rs)

   Demonstrates TypeDID as a secure envelope over multiple agent protocols:

   - A2A-style request/reply delegation.
   - ACP-style send-only editor context.
   - BAND-style room message through the generic secure-envelope adapter.

   The outer protocols stay responsible for rooms, sessions, tasks, routing,
   and UX. TypeDID provides DID sender/recipient binding, encrypted payloads,
   reply binding, and the Typesec policy handoff. *)

open Typesec
open Typesec_did

(* The Rust example propagates errors with [?] out of [main]. *)
let ok_did = function Ok v -> v | Error e -> failwith (Did_error.to_string e)
let ok_cap = function Ok v -> v | Error e -> failwith (Capability.error_to_string e)
let ok_reveal = function Ok v -> v | Error e -> failwith (Secure_value.error_to_string e)

let profiled_body body =
  body
  |> Message.with_claim "org" "acme"
  |> Message.with_claim "agent_id" "agent:demo"
  |> Message.with_claim "purpose" "demonstration"

(* [AgentMessagePolicy]: only [allowed_subject] may read the release-review
   room. *)
let agent_message_policy ~allowed_subject : Policy.engine =
  Policy.of_fun (fun ~subject ~action ~resource _ctx ->
      if subject = allowed_subject && action = "read_sensitive" && resource = "room/release-review" then
        Policy.Allow
      else Policy.Deny (Printf.sprintf "%s may not %s %s" subject action resource))

(* [mint_agent_read]: the result type pins the permission to
   [Perm.read_sensitive] on a generic resource. *)
let mint_agent_read policy (subject : Did.t) (resource : Resource.generic Resource.t) :
    ((Perm.read_sensitive, Resource.generic) Capability.t, Capability.error) result =
  Capability.mint_capability Perm.read_sensitive policy ~subject:(Did.as_str subject) resource

(* Reveal a verified [Sensitive] payload. [Secure_value.read_sensitive_sensitive]
   is the witness that [read_sensitive] may reveal [sensitive] data; a weaker
   capability (say [Perm.read_internal]) has no such witness and is a type
   error, as the missing trait impl is in Rust. *)
let reveal_payload read verified =
  ok_reveal (Secure_value.reveal Secure_value.read_sensitive_sensitive read (Gateway.payload verified))

let () =
  print_endline "=== TypeDID Agent Communications Demo ===\n";

  let planner_key = Ed25519_key.from_seed "planner-agent" in
  let reviewer_key = Ed25519_key.from_seed "reviewer-agent" in

  let planner = Did.key (Ed25519_key.signing_public planner_key) in
  let reviewer = Did.key (Ed25519_key.signing_public reviewer_key) in

  let resolver =
    Document.static_resolver
      [ Ed25519_key.document planner_key planner; Ed25519_key.document reviewer_key reviewer ]
  in
  let key_store =
    Ed25519_store.create ()
    |> Ed25519_store.with_key planner planner_key
    |> Ed25519_store.with_key reviewer reviewer_key
  in
  let keys = Ed25519_store.as_key_store key_store in

  let local_profiles = [ Typedid.ed25519_x25519_chacha20 () ] in
  let remote_profiles = [ Typedid.ed25519_x25519_chacha20 () ] in
  let gateway = Gateway.typedid_gateway resolver keys reviewer in
  let policy = agent_message_policy ~allowed_subject:(Did.as_str planner) in

  let a2a = Adapter.a2a in
  let a2a_envelope =
    ok_did
      (Adapter.wrap a2a
         {
           id = "a2a-delegate-1";
           from = planner;
           to_ = reviewer;
           conversation_id = "task/review-42";
           mode = Typedid.Request_reply;
           body = profiled_body (Message.agent_delegate "room/release-review" ~privacy:"secret");
           payload =
             {|{"jsonrpc":"2.0","method":"message/send","params":{"text":"review the release diff"}}|};
           local_profiles;
           remote_profiles;
         }
         resolver keys)
  in
  let a2a_verified = ok_did (Gateway.open_message gateway a2a_envelope) in
  let read = ok_cap (mint_agent_read policy (Gateway.subject a2a_verified) (Gateway.resource a2a_verified)) in
  let a2a_reply =
    ok_did
      (Seal.typedid_reply "a2a-delegate-reply-1" ~from:reviewer ~to_:planner a2a_verified
         {|{"status":"accepted","result":"release diff reviewed"}|} resolver keys)
  in
  Printf.printf "A2A:  %s %s -> %s\n" (Adapter.content_type a2a)
    (Gateway.conversation a2a_verified).conversation_id
    (reveal_payload read a2a_verified);
  Printf.printf "A2A reply: bound to %s\n\n" (Option.get a2a_reply.body.reply_to).ref_id;

  let acp = Adapter.acp in
  let acp_envelope =
    ok_did
      (Adapter.wrap acp
         {
           id = "acp-editor-context-1";
           from = planner;
           to_ = reviewer;
           conversation_id = "session/editor-7";
           mode = Typedid.Send;
           body = profiled_body (Message.agent_message "room/release-review" ~privacy:"secret");
           payload = "private editor context: staged files and reviewer notes";
           local_profiles;
           remote_profiles;
         }
         resolver keys)
  in
  let acp_verified = ok_did (Gateway.open_message gateway acp_envelope) in
  let read = ok_cap (mint_agent_read policy (Gateway.subject acp_verified) (Gateway.resource acp_verified)) in
  Printf.printf "ACP:  %s %s -> %s\n" (Adapter.content_type acp)
    (Gateway.conversation acp_verified).conversation_id
    (reveal_payload read acp_verified);

  let band = Adapter.band in
  let band_envelope =
    ok_did
      (Adapter.wrap band
         {
           id = "band-room-message-1";
           from = planner;
           to_ = reviewer;
           conversation_id = "room/release-review";
           mode = Typedid.Send;
           body = profiled_body (Message.agent_message "room/release-review" ~privacy:"secret");
           payload = "room message: coordinate reviewer and docs agents";
           local_profiles;
           remote_profiles;
         }
         resolver keys)
  in
  let band_verified = ok_did (Gateway.open_message gateway band_envelope) in
  let read = ok_cap (mint_agent_read policy (Gateway.subject band_verified) (Gateway.resource band_verified)) in
  Printf.printf "BAND: %s %s -> %s\n" (Adapter.content_type band)
    (Gateway.conversation band_verified).conversation_id
    (reveal_payload read band_verified);

  print_endline "\n=== Demo complete ==="
