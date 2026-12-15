(* The proxy test state (`proxy/tests.rs` `state`, `proxy/stream/tests.rs`
   `state`) and JSON helpers. *)

open Typesec
open Test_harness

let policy =
  {|
roles:
  - name: analyst
    permissions: [read]
    resources: ["reports/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst]
|}

let state ?(filter_tools = false) ?(read_from_arg = true) () : Typesec_cli.Proxy_scrub.state =
  let guard = Tool_guard.create (rbac policy) in
  let read =
    if read_from_arg then { (Tool_guard.binding ~tool:"read_report" ~action:"read" ~resource:"reports/unspecified") with resource_arg = Some "report" }
    else Tool_guard.binding ~tool:"read_report" ~action:"read" ~resource:"reports/q1"
  in
  Tool_guard.bind guard read;
  Tool_guard.bind guard (Tool_guard.binding ~tool:"wipe_disk" ~action:"execute" ~resource:"infra/disk");
  { guard; subject = "agent:analyst"; ctx = Policy.empty_context; filter_tools }

let openai = Option.get (Dialects.find "openai")
let anthropic = Option.get (Dialects.find "anthropic")
let parse s = get_ok "json" (Json.parse s)

let path keys v =
  List.fold_left
    (fun acc k ->
      Option.bind acc (fun v ->
          match (k, v) with `K k, _ -> Json.get k v | `I i, Json.Array l -> List.nth_opt l i | _ -> None))
    (Some v) keys

let str_at keys v = Option.bind (path keys v) Json.as_string
let arr_at keys v = match path keys v with Some (Json.Array l) -> l | _ -> []
