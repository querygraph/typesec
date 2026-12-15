module De = Typesec_serde.Serde_de
module Ser = Typesec_serde.Serde_ser

type t = {
  subject : string;
  action : string;
  resource : string;
  tool_name : string option;
  call_id : string option;
  issued_at : Time.t;
  expires_at : Time.t;
}

let make ~subject ~action ~resource ~now ~ttl =
  { subject; action; resource; tool_name = None; call_id = None; issued_at = now; expires_at = Time.add now ttl }

let for_tool_call tool call_id t = { t with tool_name = Some tool; call_id }

let to_json t =
  Ser.obj
    [
      ("subject", Some (Ser.str t.subject));
      ("action", Some (Ser.str t.action));
      ("resource", Some (Ser.str t.resource));
      ("tool_name", Option.map Ser.str t.tool_name);
      ("call_id", Option.map Ser.str t.call_id);
      ("issued_at", Some (Ser.str (Time.to_string t.issued_at)));
      ("expires_at", Some (Ser.str (Time.to_string t.expires_at)));
    ]

let decode r =
  let subject = ref None and action = ref None and resource = ref None in
  let tool_name = ref None and call_id = ref None and issued_at = ref None and expires_at = ref None in
  De.struct_ ~name:"DecisionReceipt"
    ~fields:[ "subject"; "action"; "resource"; "tool_name"; "call_id"; "issued_at"; "expires_at" ]
    ~defaults:[ "tool_name"; "call_id" ]
    ~deny_unknown:false
    (fun r -> function
      | "subject" -> subject := Some (De.string r)
      | "action" -> action := Some (De.string r)
      | "resource" -> resource := Some (De.string r)
      | "tool_name" -> tool_name := De.option De.string r
      | "call_id" -> call_id := De.option De.string r
      | "issued_at" -> issued_at := Some (Wire_time.decode r)
      | _ -> expires_at := Some (Wire_time.decode r))
    (fun () ->
      let subject = De.required "subject" !subject in
      let action = De.required "action" !action in
      let resource = De.required "resource" !resource in
      let issued_at = De.required "issued_at" !issued_at in
      let expires_at = De.required "expires_at" !expires_at in
      { subject; action; resource; tool_name = !tool_name; call_id = !call_id; issued_at; expires_at })
    r
