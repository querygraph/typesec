(* One entry point for a JavaScript host, like the Python bridge's
   `typesec_call`: [call op request_json] returns {"ok": text} or
   {"err": message}. Gates are kept in a handle table; the JS shim
   (js/typesec_wasm.mjs) frees a handle when its wrapper is collected.
   test/driver.exe runs this same code natively for the differential. *)

open Typesec

let gates : (string, [ `Gate of Api.Gate.t | `Tools of Api.Tool_gate.t | `Vault of Api.Memory_vault.t ]) Hashtbl.t =
  Hashtbl.create 16

let lock = Mutex.create ()

let answer = function
  | Ok v -> Json.to_string (Json.obj [ ("ok", Json.String v) ])
  | Error e -> Json.to_string (Json.obj [ ("err", Json.String e) ])

let call op raw =
  Mutex.protect lock @@ fun () ->
  match Json.parse raw with
  | Error e -> answer (Error ("bad request: " ^ e))
  | Ok req ->
      let s k = Option.value (Json.get_string k req) ~default:"" and o k = Json.get_string k req in
      let h = s "h" in
      let keep wrap = Result.map (fun g -> Hashtbl.replace gates h (wrap g); "ok") in
      let with_ f = match Hashtbl.find_opt gates h with Some g -> f g | None -> Error "no gate" in
      let wrong = Error "handle is a different kind of gate" in
      let module W = Api in
      answer
        (match op with
         | "gate_new" -> keep (fun g -> `Gate g) (W.Gate.create ~policy_yaml:(s "policy") ~format:(s "format"))
         | "gate_check" ->
             with_ (function
               | `Gate g -> Ok (W.Gate.check g ~subject:(s "subject") ~action:(s "action") ~resource:(s "resource") ~purpose:(o "purpose"))
               | _ -> wrong)
         | "tool_new" ->
             keep (fun g -> `Tools g) (W.Tool_gate.create ~policy_yaml:(s "policy") ~format:(s "format") ~bindings_json:(s "bindings"))
         | "check_tool" ->
             with_ (function
               | `Tools g -> W.Tool_gate.check_tool g ~subject:(s "subject") ~tool_name:(s "tool") ~arguments_json:(o "arguments") ~purpose:(o "purpose")
               | _ -> wrong)
         | "guard_json" ->
             with_ (function
               | `Tools g -> W.Tool_gate.guard_json g ~subject:(s "subject") ~payload_json:(s "payload") ~dialect:(s "dialect") ~purpose:(o "purpose")
               | _ -> wrong)
         | "filter_tools" ->
             with_ (function
               | `Tools g -> W.Tool_gate.filter_tools g ~subject:(s "subject") ~tools_json:(s "tools") ~dialect:(s "dialect") ~purpose:(o "purpose")
               | _ -> wrong)
         | "mem_new" -> keep (fun g -> `Vault g) (W.Memory_vault.create ~policy_yaml:(s "policy") ~format:(s "format"))
         | "remember" ->
             with_ (function
               | `Vault g -> W.Memory_vault.remember g ~subject:(s "subject") ~space:(s "space") ~text:(s "text") ~kind:(o "kind")
               | _ -> wrong)
         | "recall" ->
             with_ (function
               | `Vault g -> W.Memory_vault.recall g ~subject:(s "subject") ~space:(s "space") ~query:(o "query") ~clearance:(o "clearance")
               | _ -> wrong)
         | "forget" ->
             let ids = match Json.get "ids" req with Some (Json.Array xs) -> List.filter_map Json.as_string xs | _ -> [] in
             with_ (function `Vault g -> W.Memory_vault.forget g ~subject:(s "subject") ~space:(s "space") ~ids | _ -> wrong)
         | "free" -> Hashtbl.remove gates h; Ok "ok"
         | _ -> Error ("unknown op " ^ op))
