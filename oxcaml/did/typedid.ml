module De = Typesec_serde.Serde_de
module Ser = Typesec_serde.Serde_ser

type mode = Send | Request_reply

let mode_name = function Send -> "send" | Request_reply -> "request_reply"

type conversation = {
  conversation_id : string;
  mode : mode;
  profile : string;
  protocol : string;
  expires_at : Int64.t option;
}

let conversation conversation_id mode ~profile ~protocol = { conversation_id; mode; profile; protocol; expires_at = None }
let with_expires_at t c = { c with expires_at = Some t }

type profile = {
  id : string;
  did_methods : string list;
  signing : string list;
  key_agreement : string list;
  encryption : string list;
  transport_bindings : string list;
  modes : mode list;
  max_payload_bytes : int option;
  required_claims : string list;
  policy_actions : string list;
  retention : string option;
  audit : string option;
}

let ed25519_x25519_chacha20 () =
  {
    id = "typedid/v1/x25519-chacha20poly1305-ed25519";
    did_methods = [ "did:web"; "did:key"; "did:indy" ];
    signing = [ "Ed25519" ];
    key_agreement = [ "X25519" ];
    encryption = [ "ChaCha20-Poly1305" ];
    transport_bindings = [ "a2a"; "acp"; "band"; "https"; "websocket" ];
    modes = [ Send; Request_reply ];
    max_payload_bytes = Some (1024 * 1024);
    required_claims = [ "org"; "agent_id"; "purpose" ];
    policy_actions = [ "agent:message"; "agent:delegate"; "ai:infer" ];
    retention = Some "sender-encrypted-payload-only";
    audit = Some "envelope-metadata-and-policy-decision";
  }

let intersects l r = List.exists (fun v -> List.mem v r) l

let is_compatible_with local remote ~protocol mode =
  local.id = remote.id
  && List.mem protocol local.transport_bindings
  && List.mem protocol remote.transport_bindings
  && List.mem mode local.modes && List.mem mode remote.modes
  && intersects local.did_methods remote.did_methods
  && intersects local.signing remote.signing
  && intersects local.key_agreement remote.key_agreement
  && intersects local.encryption remote.encryption

type negotiated = {
  n_id : string;
  n_max_payload_bytes : int option;
  n_required_claims : string list;
  n_policy_actions : string list;
  n_retention : string option;
  n_audit : string option;
}

let conflicts a b = match (a, b) with Some x, Some y -> x <> y | _ -> false
let first_some a b = match a with Some _ -> a | None -> b

let negotiate local remote ~protocol mode =
  let pair c o =
    if (not (is_compatible_with c o ~protocol mode)) || conflicts c.retention o.retention || conflicts c.audit o.audit
    then None
    else
      let required =
        List.fold_left (fun acc claim -> if List.mem claim acc then acc else acc @ [ claim ]) c.required_claims
          o.required_claims
      in
      Some
        {
          n_id = c.id;
          n_max_payload_bytes =
            (match (c.max_payload_bytes, o.max_payload_bytes) with
            | Some a, Some b -> Some (min a b)
            | (Some _ as a), None | None, (Some _ as a) -> a
            | None, None -> None);
          n_required_claims = required;
          n_policy_actions = List.filter (fun a -> List.mem a o.policy_actions) c.policy_actions;
          n_retention = first_some c.retention o.retention;
          n_audit = first_some c.audit o.audit;
        }
  in
  match List.find_map (fun c -> List.find_map (pair c) remote) local with
  | Some n -> Ok n
  | None -> Error Did_error.No_compatible_typedid_profile

type profile_resolver = { resolve_profiles : string -> (profile list, Did_error.t) result }

let static_profile_resolver entries =
  let tbl = Hashtbl.create 8 in
  List.iter (fun (k, v) -> Hashtbl.replace tbl k v) entries;
  {
    resolve_profiles =
      (fun target ->
        match Hashtbl.find_opt tbl target with Some p -> Ok p | None -> Error (Did_error.Unresolved target));
  }

(* ---- wire --------------------------------------------------------------- *)

let mode_to_json m = Ser.str (mode_name m)

let decode_mode r =
  match De.unit_enum ~name:"TypeDidMode" ~variants:[ "send"; "request_reply" ] r with
  | "send" -> Send
  | _ -> Request_reply

let conversation_to_json c =
  Ser.obj
    [
      ("conversation_id", Some (Ser.str c.conversation_id));
      ("mode", Some (mode_to_json c.mode));
      ("profile", Some (Ser.str c.profile));
      ("protocol", Some (Ser.str c.protocol));
      ("expires_at", Option.map Ser.u64 c.expires_at);
    ]

let decode_conversation r =
  let id = ref None and mode = ref None and profile = ref None and protocol = ref None and exp = ref None in
  De.struct_ ~name:"TypeDidConversation"
    ~fields:[ "conversation_id"; "mode"; "profile"; "protocol"; "expires_at" ]
    ~defaults:[ "expires_at" ]
    ~deny_unknown:false
    (fun r -> function
      | "conversation_id" -> id := Some (De.string r)
      | "mode" -> mode := Some (decode_mode r)
      | "profile" -> profile := Some (De.string r)
      | "protocol" -> protocol := Some (De.string r)
      | _ -> exp := De.option De.u64 r)
    (fun () ->
      let conversation_id = De.required "conversation_id" !id in
      let mode = De.required "mode" !mode in
      let profile = De.required "profile" !profile in
      let protocol = De.required "protocol" !protocol in
      { conversation_id; mode; profile; protocol; expires_at = !exp })
    r

let strs = Ser.list Ser.str

let profile_to_json p =
  Ser.obj
    [
      ("id", Some (Ser.str p.id));
      ("did_methods", Some (strs p.did_methods));
      ("signing", Some (strs p.signing));
      ("key_agreement", Some (strs p.key_agreement));
      ("encryption", Some (strs p.encryption));
      ("transport_bindings", Some (strs p.transport_bindings));
      ("modes", Some (Ser.list mode_to_json p.modes));
      ("max_payload_bytes", Option.map Ser.int p.max_payload_bytes);
      ("required_claims", Some (strs p.required_claims));
      ("policy_actions", Some (strs p.policy_actions));
      ("retention", Option.map Ser.str p.retention);
      ("audit", Option.map Ser.str p.audit);
    ]

let profile_fields =
  [
    "id"; "did_methods"; "signing"; "key_agreement"; "encryption"; "transport_bindings"; "modes"; "max_payload_bytes";
    "required_claims"; "policy_actions"; "retention"; "audit";
  ]

let decode_profile r =
  let lists = Hashtbl.create 8 in
  let id = ref None and modes = ref [] and max = ref None and retention = ref None and audit = ref None in
  De.struct_ ~name:"TypeDidProfile" ~fields:profile_fields ~defaults:(List.tl profile_fields)
    ~deny_unknown:false
    (fun r -> function
      | "id" -> id := Some (De.string r)
      | "modes" -> modes := De.seq decode_mode r
      | "max_payload_bytes" -> max := De.option De.usize r
      | "retention" -> retention := De.option De.string r
      | "audit" -> audit := De.option De.string r
      | k -> Hashtbl.replace lists k (De.seq De.string r))
    (fun () ->
      let l k = Option.value ~default:[] (Hashtbl.find_opt lists k) in
      {
        id = De.required "id" !id;
        did_methods = l "did_methods";
        signing = l "signing";
        key_agreement = l "key_agreement";
        encryption = l "encryption";
        transport_bindings = l "transport_bindings";
        modes = !modes;
        max_payload_bytes = !max;
        required_claims = l "required_claims";
        policy_actions = l "policy_actions";
        retention = !retention;
        audit = !audit;
      })
    r
