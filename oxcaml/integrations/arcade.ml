(* Arcade-style tool authorization ([typesec_integrations::arcade]). *)

open Typesec

(** The request body asking Arcade whether a tool is authorized for a user. *)
type request = { tool_name : string; user_id : string }

let request_to_json r = Json.obj [ ("tool_name", Json.String r.tool_name); ("user_id", Json.String r.user_id) ]

type t = { provider : Provider.t; tool_map : (string * string) list (* resource -> tool; last mapping wins *) }

(** [ArcadeToolAuthEngine::new] / [with_http]: defaults to
    [https://api.arcade.dev] and libcurl. *)
let create ?http ?(base_url = "https://api.arcade.dev") ~api_key () =
  { provider = Provider.create ?http ~api_key ~base_url (); tool_map = [] }

(** Map a TypeSec resource id to an Arcade tool name. *)
let with_tool_mapping ~resource ~tool t = { t with tool_map = (resource, tool) :: List.remove_assoc resource t.tool_map }

(* An explicit mapping, else a resource that already looks like a tool name. *)
let tool_name_for t resource =
  match List.assoc_opt resource t.tool_map with
  | Some tool -> Some tool
  | None -> if String.contains resource '.' then Some resource else None

let parse_response v =
  let status = ref "" and url = ref None in
  Result.map
    (fun () -> (!status, !url))
    (Provider.from_value_struct ~name:"ArcadeToolAuthResponse" ~fields:[ ("status", false); ("url", true) ] v (fun k c ->
         if k = "status" then status := Serde_de.c_string c else url := Serde_de.c_option (fun c -> Serde_de.c_string c) c))

let check t ~subject ~action ~resource : Policy.result =
  if action <> "execute" && action <> "read" && action <> "write" then
    Policy.delegate "arcade" (Printf.sprintf "Arcade tool auth does not handle action '%s'" action)
  else
    match tool_name_for t resource with
    | None -> Policy.delegate "arcade" (Printf.sprintf "no Arcade tool mapping for resource '%s'" resource)
    | Some tool_name -> (
        let url = Provider.base_url t.provider ^ "/v1/tools/authorize" in
        match Provider.bearer_post t.provider ~url (request_to_json { tool_name; user_id = subject }) ~parse:parse_response with
        | Ok ("completed", _) -> Policy.Allow
        | Ok (status, url) ->
            let url = match url with Some u -> "; authorize at " ^ u | None -> "" in
            Policy.Deny (Printf.sprintf "Arcade authorization for tool '%s' is '%s'%s" tool_name status url)
        | Error (Provider.Parse e) -> Policy.Deny ("Arcade response parse error: " ^ e)
        | Error (Provider.Transport e) -> Policy.Deny ("Arcade authorization check failed: " ^ e))

let engine t : Policy.engine = Policy.of_fun (fun ~subject ~action ~resource _ctx -> check t ~subject ~action ~resource)
