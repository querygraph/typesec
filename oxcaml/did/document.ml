module De = Typesec_serde.Serde_de
module Ser = Typesec_serde.Serde_ser

type verification_method = {
  id : string;
  method_type : string;
  controller : Did.t;
  public_key_hex : string;
  key_version : Int64.t option;
  key_status : string option;
}

let local_method id controller public_key =
  {
    id;
    method_type = "TypesecDemoKey2026";
    controller;
    public_key_hex = Crypto.hex_encode public_key;
    key_version = None;
    key_status = None;
  }

let public_key m = Crypto.hex_decode m.public_key_hex

type service = { service_id : string; service_type : string; service_endpoint : string }

type t = {
  doc_id : Did.t;
  verification_method : verification_method list;
  authentication : string list;
  key_agreement : string list;
  service : service list;
}

let single_key did public_key =
  let key_id = Did.as_str did ^ "#key-1" in
  {
    doc_id = did;
    verification_method = [ local_method key_id did public_key ];
    authentication = [ key_id ];
    key_agreement = [ key_id ];
    service = [];
  }

let versioned id method_type controller public =
  {
    id;
    method_type;
    controller;
    public_key_hex = Crypto.hex_encode public;
    key_version = Some 1L;
    key_status = Some "active";
  }

let with_signing_and_agreement_keys did ~signing_public ~agreement_public =
  let signing_id = Did.as_str did ^ "#key-1" and agreement_id = Did.as_str did ^ "#key-2" in
  {
    doc_id = did;
    verification_method =
      [
        versioned signing_id "Ed25519VerificationKey2020" did signing_public;
        versioned agreement_id "X25519KeyAgreementKey2020" did agreement_public;
      ];
    authentication = [ signing_id ];
    key_agreement = [ agreement_id ];
    service = [];
  }

let find_method t id = List.find_opt (fun m -> m.id = id) t.verification_method
let missing kid = Error (Did_error.Missing_verification_method kid)

let authentication_key t kid =
  if not (List.mem kid t.authentication) then missing kid
  else match find_method t kid with Some m -> Ok m | None -> missing kid

let key_agreement_key t =
  match t.key_agreement with
  | [] -> Error Did_error.Missing_key_agreement
  | kid :: _ -> ( match find_method t kid with Some m -> Ok m | None -> missing kid)

let key_agreement_keys t =
  if t.key_agreement = [] then Error Did_error.Missing_key_agreement
  else
    let rec collect acc = function
      | [] -> Ok (List.rev acc)
      | kid :: rest -> ( match find_method t kid with Some m -> collect (m :: acc) rest | None -> missing kid)
    in
    collect [] t.key_agreement

type resolver = { resolve : Did.t -> (t, Did_error.t) result }

let static_resolver docs =
  let tbl = Hashtbl.create 8 in
  List.iter (fun d -> Hashtbl.replace tbl (Did.as_str d.doc_id) d) docs;
  {
    resolve =
      (fun did ->
        match Hashtbl.find_opt tbl (Did.as_str did) with
        | Some d -> Ok d
        | None -> Error (Did_error.Unresolved (Did.as_str did)));
  }

(* ---- wire --------------------------------------------------------------- *)

let method_to_json m =
  Ser.obj
    [
      ("id", Some (Ser.str m.id));
      ("type", Some (Ser.str m.method_type));
      ("controller", Some (Ser.str (Did.as_str m.controller)));
      ("public_key_hex", Some (Ser.str m.public_key_hex));
      ("key_version", Option.map Ser.u64 m.key_version);
      ("key_status", Option.map Ser.str m.key_status);
    ]

let service_to_json s =
  Ser.obj
    [
      ("id", Some (Ser.str s.service_id));
      ("type", Some (Ser.str s.service_type));
      ("service_endpoint", Some (Ser.str s.service_endpoint));
    ]

let to_json t =
  Ser.obj
    [
      ("id", Some (Ser.str (Did.as_str t.doc_id)));
      ("verification_method", Some (Ser.list method_to_json t.verification_method));
      ("authentication", Some (Ser.list Ser.str t.authentication));
      ("key_agreement", Some (Ser.list Ser.str t.key_agreement));
      ("service", Some (Ser.list service_to_json t.service));
    ]

let decode_method r =
  let id = ref None and ty = ref None and controller = ref None and hex = ref None in
  let version = ref None and status = ref None in
  De.struct_ ~name:"VerificationMethod"
    ~fields:[ "id"; "type"; "controller"; "public_key_hex"; "key_version"; "key_status" ]
    ~defaults:[ "key_version"; "key_status" ]
    ~deny_unknown:false
    (fun r -> function
      | "id" -> id := Some (De.string r)
      | "type" -> ty := Some (De.string r)
      | "controller" -> controller := Some (Did.decode r)
      | "public_key_hex" -> hex := Some (De.string r)
      | "key_version" -> version := De.option De.u64 r
      | _ -> status := De.option De.string r)
    (fun () ->
      let id = De.required "id" !id in
      let method_type = De.required "type" !ty in
      let controller = De.required "controller" !controller in
      let public_key_hex = De.required "public_key_hex" !hex in
      { id; method_type; controller; public_key_hex; key_version = !version; key_status = !status })
    r

let decode_service r =
  let id = ref None and ty = ref None and ep = ref None in
  De.struct_ ~name:"DidService" ~fields:[ "id"; "type"; "service_endpoint" ] ~deny_unknown:false
    (fun r -> function
      | "id" -> id := Some (De.string r)
      | "type" -> ty := Some (De.string r)
      | _ -> ep := Some (De.string r))
    (fun () ->
      let service_id = De.required "id" !id in
      let service_type = De.required "type" !ty in
      let service_endpoint = De.required "service_endpoint" !ep in
      { service_id; service_type; service_endpoint })
    r

let decode r =
  let id = ref None and vm = ref [] and auth = ref [] and ka = ref [] and svc = ref [] in
  De.struct_ ~name:"DidDocument"
    ~fields:[ "id"; "verification_method"; "authentication"; "key_agreement"; "service" ]
    ~defaults:[ "verification_method"; "authentication"; "key_agreement"; "service" ]
    ~deny_unknown:false
    (fun r -> function
      | "id" -> id := Some (Did.decode r)
      | "verification_method" -> vm := De.seq decode_method r
      | "authentication" -> auth := De.seq De.string r
      | "key_agreement" -> ka := De.seq De.string r
      | _ -> svc := De.seq decode_service r)
    (fun () ->
      let doc_id = De.required "id" !id in
      { doc_id; verification_method = !vm; authentication = !auth; key_agreement = !ka; service = !svc })
    r
