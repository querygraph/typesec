type t = { protocol : string }

let a2a = { protocol = "a2a" }
let acp = { protocol = "acp" }
let band = { protocol = "band" }
let https = { protocol = "https" }
let content_type _ = "application/vnd.typedid.envelope+json"

type wrap_request = {
  id : string;
  from : Did.t;
  to_ : Did.t;
  conversation_id : string;
  mode : Typedid.mode;
  body : Message.body;
  payload : string;
  local_profiles : Typedid.profile list;
  remote_profiles : Typedid.profile list;
}

let ( let* ) = Result.bind

let wrap t (r : wrap_request) resolver keys =
  let* p = Typedid.negotiate r.local_profiles r.remote_profiles ~protocol:t.protocol r.mode in
  let* () =
    if List.mem r.body.action p.n_policy_actions then Ok () else Error (Did_error.Action_not_negotiated r.body.action)
  in
  let* () =
    match List.find_opt (fun c -> not (List.mem_assoc c r.body.claims)) p.n_required_claims with
    | Some c -> Error (Did_error.Missing_required_claim c)
    | None -> Ok ()
  in
  let* () =
    match p.n_max_payload_bytes with
    | Some max when String.length r.payload > max ->
        Error (Did_error.Payload_too_large { size = String.length r.payload; max })
    | _ -> Ok ()
  in
  let conversation = Typedid.conversation r.conversation_id r.mode ~profile:p.n_id ~protocol:t.protocol in
  Seal.typedid r.id ~from:r.from ~to_:r.to_ r.body conversation r.payload resolver keys
