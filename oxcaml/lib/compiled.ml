(* Policy format detection and compilation, as the Python binding
   (`typesec-python/src/{format,engine}.rs`) does them. *)

type format = Rbac | Odrl | Graph

let detect (explicit : string option) (yaml : string) : (format, string) result =
  let has s = Utf8.contains ~haystack:yaml ~needle:s in
  match explicit with
  | Some "rbac" -> Ok Rbac
  | Some "odrl" -> Ok Odrl
  | Some "graph" -> Ok Graph
  | Some other -> Error (Printf.sprintf "unsupported policy format '%s'; use rbac, odrl, or graph" other)
  | None when has "graph_policy:" -> Ok Graph
  | None when has "roles:" -> Ok Rbac
  | None when has "policies:" -> Ok Odrl
  | None -> Error "could not detect policy format; pass format='rbac', 'odrl', or 'graph'"

let compile (yaml : string) (fmt : format) : (Policy.engine, string) result =
  let wrap prefix = Result.map_error (fun e -> prefix ^ e) in
  match fmt with
  | Rbac -> Rbac.of_yaml yaml |> Result.map Rbac.engine |> wrap "RBAC YAML parse error: "
  | Odrl -> Odrl.of_yaml yaml |> Result.map Odrl.engine |> wrap "ODRL YAML parse error: "
  | Graph -> Graph_policy.of_yaml yaml |> Result.map Graph_policy.engine |> wrap "graph policy YAML parse error: "

(* `decision_from_result`: (allowed, reason). *)
let decision (r : Policy.result) : bool * string option =
  match r with
  | Policy.Allow -> (true, None)
  | Policy.Deny reason -> (false, Some reason)
  | Policy.Delegate d -> (false, Some (Printf.sprintf "policy delegated to %s: %s" d.engine d.reason))
