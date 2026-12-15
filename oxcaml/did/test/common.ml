(* did/tests/common.rs *)

open Typesec_did
module Policy = Typesec.Policy

let show = Did_error.to_string
let ok name r = Check.ok ~show name r
let is_err name pred r = match r with Error e when pred e -> () | Error e -> Check.fail "%s: wrong error %s" name (show e) | Ok _ -> Check.fail "%s: expected an error" name

let prompt_policy =
  Policy.of_fun (fun ~subject ~action ~resource _ ->
      if subject = "did:key:z616c696365" && (action = "ai:infer" || action = "read_sensitive") && resource = "prompt/session/123"
      then Policy.Allow
      else Policy.Deny "not allowed")

let agent_policy allowed_subject =
  Policy.of_fun (fun ~subject ~action ~resource _ ->
      if subject = allowed_subject
         && List.mem action [ "agent:message"; "agent:delegate"; "read_sensitive" ]
         && resource = "room/acme-support"
      then Policy.Allow
      else Policy.Deny "agent message denied")

let allow_all = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.Allow)

(* Demo-crypto fixture: alice and agent with deterministic keys. *)
let fixture () =
  let alice = Did.key "alice" and agent = Did.key "agent" in
  let alice_key = Demo_store.from_seed "alice" and agent_key = Demo_store.from_seed "agent" in
  let resolver =
    Document.static_resolver
      [
        Document.single_key alice (Demo_store.public_key alice_key);
        Document.single_key agent (Demo_store.public_key agent_key);
      ]
  in
  (alice, agent, resolver, Demo_store.as_key_store [ (alice, alice_key); (agent, agent_key) ])

let ed25519_fixture_store () =
  let alice_key = Ed25519_key.from_seed "alice-ed25519" and agent_key = Ed25519_key.from_seed "agent-ed25519" in
  let alice = Did.key (Ed25519_key.signing_public alice_key) and agent = Did.key (Ed25519_key.signing_public agent_key) in
  let resolver = Document.static_resolver [ Ed25519_key.document alice_key alice; Ed25519_key.document agent_key agent ] in
  let store = Ed25519_store.(create () |> with_key alice alice_key |> with_key agent agent_key) in
  (alice, agent, resolver, store)

let ed25519_fixture () =
  let alice, agent, resolver, store = ed25519_fixture_store () in
  (alice, agent, resolver, Ed25519_store.as_key_store store)

let did_of s = Result.get_ok (Did.parse s)
let web s = Result.get_ok (Did.web s)
let now () = Crypto.unix_time ()
let reveal_prompt read p = Typesec.Secure_value.(reveal read_sensitive_sensitive read (Gateway.prompt p))

let mint_read engine subject resource =
  Result.get_ok (Typesec.Capability.mint_capability Typesec.Perm.read_sensitive engine ~subject resource)

let mint_infer engine subject resource =
  Result.get_ok (Typesec.Capability.mint_capability Typesec.Perm.ai_infer engine ~subject resource)
