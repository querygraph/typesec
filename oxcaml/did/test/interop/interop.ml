(* One JSON request per stdin line, one JSON result per stdout line; the
   protocol of the throwaway Rust oracle used for the differential check
   (Rust <-> OxCaml); not part of `dune test`. *)

open Typesec_did
module Json = Typesec.Json
module R = Typesec_receipt

let parties = [ "alice"; "agent"; "eve"; "bob" ]
let str k v = Option.get (Json.get_string k v)
let get k v = Option.get (Json.get k v)
let decode_with f v = Result.get_ok (Typesec_serde.Serde_de.from_string (Json.to_string v) f)
let ( let* ) = Result.bind
let err e = Json.obj [ ("err", Json.String e) ]
let hex = Crypto.hex_encode
let unhex s = Result.get_ok (Crypto.hex_decode s)

type universe = { resolver : Document.resolver; keys : Keystore.t; dids : (string * Did.t) list }

let ed_store script =
  let store = Ed25519_store.create () in
  let dids =
    List.map
      (fun p ->
        let key = Ed25519_key.from_seed (p ^ "-ed25519") in
        let did = Did.key (Ed25519_key.signing_public key) in
        ignore (Ed25519_store.with_key did key store);
        (p, did))
      parties
  in
  let run step =
    match step with
    | Json.Array [ Json.String "rotate"; Json.String who; Json.String seed ] ->
        Result.map ignore (Ed25519_store.rotate_key store (List.assoc who dids) (Ed25519_key.from_seed seed))
    | Json.Array [ Json.String _; Json.String who; Json.Number (Json.Int v) ] ->
        Ed25519_store.retire_key store (List.assoc who dids) (Int64.of_string v)
    | _ -> failwith "bad script"
  in
  let rec all = function [] -> Ok () | s :: rest -> Result.bind (run s) (fun () -> all rest) in
  Result.map (fun () -> (store, dids)) (all script)

let universe req =
  match Json.get_string "store" req with
  | Some "demo" ->
      let pairs = List.map (fun p -> (Did.key p, Demo_store.from_seed p)) parties in
      Ok
        {
          resolver = Document.static_resolver (List.map (fun (d, k) -> Document.single_key d (Demo_store.public_key k)) pairs);
          keys = Demo_store.as_key_store pairs;
          dids = List.map2 (fun p (d, _) -> (p, d)) parties pairs;
        }
  | _ ->
      let script = match Json.get "script" req with Some (Json.Array s) -> s | _ -> [] in
      let* store, dids = ed_store script in
      Ok
        {
          resolver = Document.static_resolver (List.map (fun (_, d) -> Result.get_ok (Ed25519_store.document store d)) dids);
          keys = Ed25519_store.as_key_store store;
          dids;
        }

let did u name = match List.assoc_opt name u.dids with Some d -> d | None -> Result.get_ok (Did.parse name)
let json_of s = Result.get_ok (Json.parse s)
let u64 v = Json.Number (Json.Int (Printf.sprintf "%Lu" v))
let any_cap = Typesec.Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> Typesec.Policy.Allow)

let reveal subject resource value =
  let cap = Result.get_ok (Typesec.Capability.mint_capability Typesec.Perm.read_sensitive any_cap ~subject resource) in
  Result.get_ok Typesec.Secure_value.(reveal read_sensitive_sensitive cap value)

let open_once u req gw env =
  match gw with
  | `Typedid g -> (
      match Gateway.open_message g env with
      | Error e -> err (Did_error.to_string e)
      | Ok v ->
          let subject = Did.as_str (Gateway.subject v) in
          Json.obj
            [
              ( "ok",
                Json.obj
                  [
                    ("subject", Json.String subject);
                    ("ref", json_of (Message.reference_to_json (Gateway.message_ref v)));
                    ("body", json_of (Message.body_to_json (Gateway.body v)));
                    ("conversation", json_of (Typedid.conversation_to_json (Gateway.conversation v)));
                    ("plaintext", Json.String (hex (reveal subject (Gateway.resource v) (Gateway.payload v))));
                    ("expires", u64 (Gateway.effective_expires_at v));
                    ("attestation", Json.String (Gateway.attestation_to_json (Gateway.attestation v)));
                  ] );
            ])
  | `Did g -> (
      ignore (u, req);
      match Gateway.open_prompt g env with
      | Error e -> err (Did_error.to_string e)
      | Ok v ->
          let subject = Did.as_str (Gateway.prompt_subject v) in
          Json.obj
            [
              ( "ok",
                Json.obj
                  [
                    ("subject", Json.String subject);
                    ("ref", json_of (Message.reference_to_json (Gateway.prompt_ref v)));
                    ("body", json_of (Message.body_to_json (Gateway.prompt_body v)));
                    ("plaintext", Json.String (hex (reveal subject (Gateway.prompt_resource v) (Gateway.prompt v))));
                    ("expires", u64 (Gateway.prompt_expires_at v));
                  ] );
            ])

let op_open req =
  match universe req with
  | Error e -> Json.obj [ ("setup_err", Json.String (Did_error.to_string e)) ]
  | Ok u -> (
      match Envelope.of_json (str "envelope" req) with
      | Error e -> Json.obj [ ("decode_err", Json.String e) ]
      | Ok env ->
          let recipient = did u (str "recipient" req) in
          let gw =
            if Json.get_string "gateway" req = Some "typedid" then
              let g = Gateway.typedid_gateway u.resolver u.keys recipient in
              `Typedid
                (match Json.get "profiles" req with
                | Some (Json.Array ps) -> Gateway.with_profiles (List.map (decode_with Typedid.decode_profile) ps) g
                | _ -> g)
            else `Did (Gateway.did_gateway u.resolver u.keys recipient)
          in
          let first = open_once u req gw env in
          if Json.get "twice" req = Some (Json.Bool true) then
            Json.obj [ ("first", first); ("second", open_once u req gw env) ]
          else first)

let seal_result = function
  | Ok (e : Envelope.t) ->
      Json.obj
        [
          ("envelope", Json.String (Envelope.to_json e));
          ("reference", json_of (Message.reference_to_json (Envelope.reference e)));
        ]
  | Error e -> err (Did_error.to_string e)

let mode_of v = decode_with Typedid.decode_mode v
let profiles k req = match get k req with Json.Array ps -> List.map (decode_with Typedid.decode_profile) ps | _ -> []

let op_seal req =
  match universe req with
  | Error e -> Json.obj [ ("setup_err", Json.String (Did_error.to_string e)) ]
  | Ok u ->
      let from = did u (str "from" req) and to_ = did u (str "to" req) in
      let plain = unhex (str "plaintext" req) and body = decode_with Message.decode_body (get "body" req) in
      let id = str "id" req in
      seal_result
        (match str "kind" req with
        | "prompt" -> Seal.prompt id ~from ~to_ body plain u.resolver u.keys
        | "reply" ->
            let prompt_ref = decode_with Message.decode_reference (get "prompt_ref" req) in
            Seal.reply (Result.get_ok (Did.parse id)) ~from ~to_ { Seal.prompt_body = body; prompt_ref } plain u.resolver
              u.keys
        | "wrap" ->
            let adapter =
              match str "protocol" req with "a2a" -> Adapter.a2a | "acp" -> Adapter.acp | "band" -> Adapter.band | _ -> Adapter.https
            in
            Adapter.wrap adapter
              {
                id;
                from;
                to_;
                conversation_id = str "conversation_id" req;
                mode = mode_of (get "mode" req);
                body;
                payload = plain;
                local_profiles = profiles "local" req;
                remote_profiles = profiles "remote" req;
              }
              u.resolver u.keys
        | "reseal" ->
            (* Re-seal a Rust envelope with its own clock and nonce: the
               output must be byte-identical. *)
            let e = Result.get_ok (Envelope.of_json (str "envelope" req)) in
            Seal.Testing.seal_at ~now:e.created_time ~nonce:(unhex e.nonce) ~id:e.id ~message_type:e.message_type
              ~from:e.from ~to_:(List.hd e.to_) e.body e.typedid plain u.resolver u.keys
        | _ ->
            let c = decode_with Typedid.decode_conversation (get "conversation" req) in
            Seal.typedid id ~from ~to_ body c plain u.resolver u.keys)

let op_documents req =
  let script = match Json.get "script" req with Some (Json.Array s) -> s | _ -> [] in
  match ed_store script with
  | Error e -> err (Did_error.to_string e)
  | Ok (store, dids) ->
      Json.obj
        [
          ( "docs",
            Json.Array
              (List.map (fun (_, d) -> Json.String (Document.to_json (Result.get_ok (Ed25519_store.document store d)))) dids)
          );
        ]

let opt_str = function Some s -> Json.String s | None -> Json.Null

let op_negotiate req =
  match Typedid.negotiate (profiles "local" req) (profiles "remote" req) ~protocol:(str "protocol" req) (mode_of (get "mode" req)) with
  | Error e -> err (Did_error.to_string e)
  | Ok n ->
      Json.obj
        [
          ( "ok",
            Json.obj
              [
                ("id", Json.String n.n_id);
                ("max", match n.n_max_payload_bytes with Some m -> Json.int m | None -> Json.Null);
                ("claims", Json.Array (List.map (fun s -> Json.String s) n.n_required_claims));
                ("actions", Json.Array (List.map (fun s -> Json.String s) n.n_policy_actions));
                ("retention", opt_str n.n_retention);
                ("audit", opt_str n.n_audit);
              ] );
        ]

(* ---- receipts ------------------------------------------------------------ *)

let time v = Result.get_ok (R.Time.parse (Option.get (Json.as_string v)))
let seed req = match get "seed" req with Json.Number (Json.Int s) -> String.make 32 (Char.chr (int_of_string s)) | _ -> assert false
let int_of k v = match Json.get k v with Some (Json.Number (Json.Int s)) -> int_of_string s | _ -> 0
let token_json t j = Json.obj [ ("token", Json.String t); ("json", Json.String j) ]
let rerr e = err (R.Receipt_error.to_string e)

let op_issue req =
  let issuer = Option.get (R.Issuer.of_seed (seed req)) in
  let now = time (get "now" req) in
  let ttl = R.Time.seconds (int_of "ttl" req) in
  let ttl = if int_of "ttl_nanos" req = 0 then ttl else R.Time.nanoseconds ((int_of "ttl" req * 1_000_000_000) + int_of "ttl_nanos" req) in
  let s = get "spec" req in
  let sv k = str k s and opt k = Json.get_string k s in
  match str "kind" req with
  | "decision" ->
      let r = R.Decision.make ~subject:(sv "subject") ~action:(sv "action") ~resource:(sv "resource") ~now ~ttl in
      let r = match opt "tool_name" with Some t -> R.Decision.for_tool_call t (opt "call_id") r | None -> r in
      token_json (R.Issuer.issue issuer r) (R.Decision.to_json r)
  | "semantic" -> (
      let action =
        List.find (fun a -> R.Semantic.action_name a = sv "action") R.Semantic.all_actions
      in
      let version = match get "model_version" s with Json.Number (Json.Int v) -> Int64.of_string ("0u" ^ v) | _ -> 0L in
      match
        R.Semantic.make ~subject:(sv "subject") ~action ~resource:(sv "resource") ~model_id:(sv "model_id") ~model_version:version
          ~artifact_hash:(sv "artifact_hash") ~policy_hash:(sv "policy_hash") ~physical_binding_hash:(opt "physical_binding_hash")
          ~now ~ttl
      with
      | Ok r -> token_json (R.Issuer.issue_semantic issuer r) (R.Semantic.to_json r)
      | Error e -> rerr e)
  | _ -> (
      let claims : R.Cognition.claims =
        {
          effect_ = (if sv "effect" = "mutated" then Mutated else No_change);
          subject = sv "subject";
          resource = sv "resource";
          job_id = sv "job_id";
          governed_source_scope = opt "governed_source_scope";
          typedid_request_digest = sv "typedid_request_digest";
          proposal_digest = sv "proposal_digest";
          governed_scan_digest = sv "governed_scan_digest";
          input_snapshot_digest = sv "input_snapshot_digest";
          policy_decision_digest = sv "policy_decision_digest";
          authorization_receipt_digest = sv "authorization_receipt_digest";
          prior_version = sv "prior_version";
          resulting_version = sv "resulting_version";
          affected_ids = (match get "affected_ids" s with Json.Array a -> List.map (fun v -> Option.get (Json.as_string v)) a | _ -> []);
          backend_commit_id = sv "backend_commit_id";
          authority_revalidated_at = time (get "authority_revalidated_at" s);
          prepared_at = time (get "prepared_at" s);
          committed_at = time (get "committed_at" s);
          issued_at = time (get "issued_at" s);
        }
      in
      match Result.bind (R.Cognition.make claims ~ttl) (fun r -> Result.map (fun t -> (t, r)) (R.Issuer.issue_cognition issuer r ~now)) with
      | Ok (t, r) -> token_json t (R.Cognition.to_json r)
      | Error e -> rerr e)

let op_verify req =
  let v = R.Verifier.create (R.Issuer.verifying_key (Option.get (R.Issuer.of_seed (seed req)))) in
  let now = time (get "now" req) and token = str "token" req in
  let res =
    match str "kind" req with
    | "decision" -> Result.map R.Decision.to_json (R.Verifier.verify v token ~now)
    | "semantic" -> Result.map R.Semantic.to_json (R.Verifier.verify_semantic v token ~now)
    | _ -> Result.map R.Cognition.to_json (R.Verifier.verify_cognition v token ~now)
  in
  match res with Ok s -> Json.obj [ ("ok", Json.String s) ] | Error e -> rerr e

let handle req =
  match str "op" req with
  | "open" -> op_open req
  | "seal" -> op_seal req
  | "documents" -> op_documents req
  | "negotiate" -> op_negotiate req
  | "issue" -> op_issue req
  | "verify" -> op_verify req
  | "did_parse" -> (
      match Did.parse (str "value" req) with
      | Ok d -> Json.obj [ ("ok", Json.String (Did.as_str d)) ]
      | Error e -> err (Did_error.to_string e))
  | _ -> Json.obj [ ("unknown", Json.Bool true) ]

let () =
  try
    while true do
      let line = input_line stdin in
      let out = try handle (json_of line) with e -> Json.obj [ ("crash", Json.String (Printexc.to_string e)) ] in
      print_endline (Json.to_string out)
    done
  with End_of_file -> ()
