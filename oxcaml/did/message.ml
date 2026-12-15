module De = Typesec_serde.Serde_de
module Ser = Typesec_serde.Serde_ser

type reference = { ref_id : string; digest : string }

type body = {
  action : string;
  resource : string;
  privacy : string;
  claims : (string * string) list;
  reply_to : reference option;
}

let make action resource privacy = { action; resource; privacy; claims = []; reply_to = None }
let infer_prompt resource = make "ai:infer" resource "secret"
let agent_message resource ~privacy = make "agent:message" resource privacy
let agent_delegate resource ~privacy = make "agent:delegate" resource privacy

let with_claim name value b =
  let claims = (name, value) :: List.remove_assoc name b.claims in
  { b with claims = List.sort (fun (a, _) (c, _) -> String.compare a c) claims }

let claim name b = List.assoc_opt name b.claims
let reference_to_json r = Ser.obj [ ("id", Some (Ser.str r.ref_id)); ("digest", Some (Ser.str r.digest)) ]

let decode_reference r =
  let id = ref None and digest = ref None in
  De.struct_ ~name:"DidMessageReference" ~fields:[ "id"; "digest" ] ~deny_unknown:false
    (fun r -> function "id" -> id := Some (De.string r) | _ -> digest := Some (De.string r))
    (fun () ->
      let ref_id = De.required "id" !id in
      let digest = De.required "digest" !digest in
      { ref_id; digest })
    r

let body_to_json b =
  Ser.obj
    [
      ("action", Some (Ser.str b.action));
      ("resource", Some (Ser.str b.resource));
      ("privacy", Some (Ser.str b.privacy));
      ("claims", if b.claims = [] then None else Some (Ser.string_map b.claims));
      ("reply_to", Option.map reference_to_json b.reply_to);
    ]

let decode_body r =
  let action = ref None and resource = ref None and privacy = ref None in
  let claims = ref [] and reply_to = ref None in
  De.struct_ ~name:"DidMessageBody" ~fields:[ "action"; "resource"; "privacy"; "claims"; "reply_to" ]
    ~defaults:[ "claims"; "reply_to" ]
    ~deny_unknown:false
    (fun r -> function
      | "action" -> action := Some (De.string r)
      | "resource" -> resource := Some (De.string r)
      | "privacy" -> privacy := Some (De.string r)
      | "claims" -> claims := De.string_map r
      | _ -> reply_to := De.option decode_reference r)
    (fun () ->
      let action = De.required "action" !action in
      let resource = De.required "resource" !resource in
      let privacy = De.required "privacy" !privacy in
      { action; resource; privacy; claims = !claims; reply_to = !reply_to })
    r
