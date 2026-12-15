module De = Typesec_serde.Serde_de
module Ser = Typesec_serde.Serde_ser

type action =
  | Publish_model
  | Consume_model
  | Access_field
  | Execute_metric
  | Execute_semantic_query
  | Access_ai_context

let names =
  [
    (Publish_model, "publish-model");
    (Consume_model, "consume-model");
    (Access_field, "access-field");
    (Execute_metric, "execute-metric");
    (Execute_semantic_query, "execute-semantic-query");
    (Access_ai_context, "access-ai-context");
  ]

let all_actions = List.map fst names
let action_name a = List.assoc a names

type t = {
  subject : string;
  action : action;
  resource : string;
  model_id : string;
  model_version : Int64.t;
  artifact_hash : string;
  policy_hash : string;
  physical_binding_hash : string option;
  issued_at : Time.t;
  expires_at : Time.t;
}

let invalid m = Error (Receipt_error.Invalid_claims m)

let validate t =
  let blank =
    List.find_opt
      (fun (_, v) -> Typesec.Utf8.trim v = "")
      [ ("subject", t.subject); ("resource", t.resource); ("model id", t.model_id) ]
  in
  match blank with
  | Some (name, _) -> invalid (name ^ " must not be empty")
  | None -> (
      if Int64.equal t.model_version 0L then invalid "model version must be positive"
      else
        let bad =
          List.find_opt
            (fun (_, v) -> match v with Some v -> not (Receipt_error.is_canonical_sha256 v) | None -> false)
            [
              ("artifact hash", Some t.artifact_hash);
              ("policy hash", Some t.policy_hash);
              ("physical binding hash", t.physical_binding_hash);
            ]
        in
        match bad with
        | Some (name, _) -> invalid (name ^ " must be sha256 with lowercase hex")
        | None ->
            if Time.compare t.expires_at t.issued_at <= 0 then
              invalid "semantic receipt expiry must follow issuance"
            else Ok ())

let make ~subject ~action ~resource ~model_id ~model_version ~artifact_hash ~policy_hash ~physical_binding_hash ~now
    ~ttl =
  let t =
    {
      subject;
      action;
      resource;
      model_id;
      model_version;
      artifact_hash;
      policy_hash;
      physical_binding_hash;
      issued_at = now;
      expires_at = Time.add now ttl;
    }
  in
  Result.map (fun () -> t) (validate t)

let to_json t =
  Ser.obj
    [
      ("subject", Some (Ser.str t.subject));
      ("action", Some (Ser.str (action_name t.action)));
      ("resource", Some (Ser.str t.resource));
      ("modelId", Some (Ser.str t.model_id));
      ("modelVersion", Some (Ser.u64 t.model_version));
      ("artifactHash", Some (Ser.str t.artifact_hash));
      ("policyHash", Some (Ser.str t.policy_hash));
      ("physicalBindingHash", Option.map Ser.str t.physical_binding_hash);
      ("issuedAt", Some (Ser.str (Time.to_string t.issued_at)));
      ("expiresAt", Some (Ser.str (Time.to_string t.expires_at)));
    ]

let fields =
  [
    "subject"; "action"; "resource"; "modelId"; "modelVersion"; "artifactHash"; "policyHash"; "physicalBindingHash";
    "issuedAt"; "expiresAt";
  ]

let decode r =
  let str = Hashtbl.create 8 and times = Hashtbl.create 2 in
  let action = ref None and version = ref None and binding = ref None in
  De.struct_ ~name:"SemanticDecisionReceipt" ~fields ~defaults:[ "physicalBindingHash" ] ~deny_unknown:true
    (fun r -> function
      | "action" ->
          let v = De.unit_enum ~name:"SemanticDecisionAction" ~variants:(List.map snd names) r in
          action := Some (fst (List.find (fun (_, n) -> n = v) names))
      | "modelVersion" -> version := Some (De.u64 r)
      | "physicalBindingHash" -> binding := De.option De.string r
      | ("issuedAt" | "expiresAt") as k -> Hashtbl.replace times k (Wire_time.decode r)
      | k -> Hashtbl.replace str k (De.string r))
    (fun () ->
      let s k = De.required k (Hashtbl.find_opt str k) in
      let subject = s "subject" in
      let action = De.required "action" !action in
      let resource = s "resource" in
      let model_id = s "modelId" in
      let model_version = De.required "modelVersion" !version in
      let artifact_hash = s "artifactHash" in
      let policy_hash = s "policyHash" in
      let issued_at = De.required "issuedAt" (Hashtbl.find_opt times "issuedAt") in
      let expires_at = De.required "expiresAt" (Hashtbl.find_opt times "expiresAt") in
      {
        subject;
        action;
        resource;
        model_id;
        model_version;
        artifact_hash;
        policy_hash;
        physical_binding_hash = !binding;
        issued_at;
        expires_at;
      })
    r
