(* `typesec check` / `typesec validate`, with the arguments, output and exit
   codes of the Rust CLI (`typesec-cli/src/commands/{check,validate}.rs`):
   check exits 0 on Allow, 1 on Deny, 2 on Delegate; errors print
   "Error: <message>" on stderr and exit 1. *)

open Typesec

let die msg = prerr_endline ("Error: " ^ msg); exit 1

(* `--name value` / `--name=value` options and boolean `--flag`s. *)
let parse_args (args : string list) ~(flags : string list) : (string * string) list =
  let rec go acc = function
    | [] -> List.rev acc
    | ("-v" | "--verbose") :: rest -> go acc rest
    | a :: rest when Utf8.starts_with ~prefix:"--" a -> (
        let body = String.sub a 2 (String.length a - 2) in
        match Utf8.split_once ~sep:"=" body with
        | Some (k, v) -> go ((k, v) :: acc) rest
        | None when List.mem body flags -> go ((body, "true") :: acc) rest
        | None -> (
            match rest with
            | v :: rest' -> go ((body, v) :: acc) rest'
            | [] -> die (Printf.sprintf "a value is required for '--%s <%s>' but none was supplied" body (String.uppercase_ascii body))))
    | a :: _ -> die (Printf.sprintf "unexpected argument '%s' found" a)
  in
  go [] args

let required opts k = match List.assoc_opt k opts with Some v -> v | None -> die (Printf.sprintf "the following required arguments were not provided: --%s <%s>" k (String.uppercase_ascii k))

(* Rust's io::Error display: "<strerror> (os error N)". *)
let read_file path =
  let os code msg = die (Printf.sprintf "%s (os error %d)" msg code) in
  match In_channel.with_open_bin path In_channel.input_all with
  | s -> if String.is_valid_utf_8 s then s else die "stream did not contain valid UTF-8"
  | exception Sys_error _ -> (
      match Unix.stat path with
      | { Unix.st_kind = Unix.S_DIR; _ } -> os 21 "Is a directory"
      | _ -> os 13 "Permission denied"
      | exception Unix.Unix_error (Unix.ENOENT, _, _) -> os 2 "No such file or directory"
      | exception Unix.Unix_error (Unix.EACCES, _, _) -> os 13 "Permission denied"
      | exception Unix.Unix_error (e, _, _) -> die (Unix.error_message e))

(* The CLI's own detector also accepts a JSON-quoted "graph_policy" key. *)
let detect_format explicit yaml =
  let has s = Utf8.contains ~haystack:yaml ~needle:s in
  match explicit with
  | Some f -> Some f
  | None when has "graph_policy:" || has "\"graph_policy\"" -> Some "graph"
  | None when has "roles:" -> Some "rbac"
  | None when has "policies:" -> Some "odrl"
  | None -> None

let undetected = "Could not detect policy format. Use --format rbac, --format odrl, or --format graph"

let load_engine fmt yaml : Policy.engine =
  let ok = function Ok e -> e | Error e -> die e in
  match fmt with
  | Some "rbac" -> Rbac.engine (ok (Rbac.of_yaml yaml))
  | Some "odrl" -> Odrl.engine (ok (Odrl.of_yaml yaml))
  | Some "graph" -> Graph_policy.engine (ok (Graph_policy.of_yaml yaml))
  | _ -> die undetected

let check args =
  let o = parse_args args ~flags:[ "json" ] in
  let policy = required o "policy" and subject = required o "subject" and action = required o "action"
  and resource = required o "resource" in
  let purpose = List.assoc_opt "purpose" o and json = List.mem_assoc "json" o in
  if List.mem_assoc "audit-log" o then die "--audit-log is not supported by the OxCaml CLI yet";
  let yaml = read_file policy in
  let fmt = detect_format (List.assoc_opt "format" o) yaml in
  let engine = load_engine fmt yaml in
  let result = Policy.check engine ~subject ~action ~resource { Policy.purpose; custom = [] } in
  if json then begin
    let s v = Json.String v in
    let decision, allowed, extra =
      match result with
      | Policy.Allow -> ("allow", true, [])
      | Policy.Deny r -> ("deny", false, [ ("reason", s r) ])
      | Policy.Delegate d ->
          ("delegate", false,
           [ ("delegate_to", s d.engine); ("delegate_engine", s d.engine) ]
           @ (match d.context with Some c -> [ ("delegate_context", s c) ] | None -> []))
    in
    let opt k = function Some v -> [ (k, s v) ] | None -> [] in
    print_endline
      (Json.pretty_fields
         ([ ("decision", s decision); ("allowed", Json.Bool allowed); ("subject", s subject); ("action", s action);
            ("resource", s resource) ]
         @ opt "format" fmt @ opt "purpose" purpose
         @ List.filter (fun (k, _) -> k = "reason") extra
         @ List.filter (fun (k, _) -> k <> "reason") extra))
  end
  else begin
    match result with
    | Policy.Allow ->
        Printf.printf "✓ ALLOW\n  Subject:  %s\n  Action:   %s\n  Resource: %s\n" subject action resource
    | Policy.Deny r ->
        Printf.printf "✗ DENY\n  Subject:  %s\n  Action:   %s\n  Resource: %s\n  Reason:   %s\n" subject action resource r
    | Policy.Delegate d ->
        Printf.printf "→ DELEGATE to: %s\n  Reason:   %s\n" d.engine d.reason;
        Option.iter (Printf.printf "  Context:  %s\n") d.context;
        print_endline "  (no definitive answer from this engine)"
  end;
  exit (match result with Policy.Allow -> 0 | Policy.Deny _ -> 1 | Policy.Delegate _ -> 2)

let validate args =
  let o = parse_args args ~flags:[] in
  let yaml = read_file (required o "policy") in
  let ok = function Ok v -> v | Error e -> die e in
  match detect_format (List.assoc_opt "format" o) yaml with
  | Some "rbac" ->
      let p = ok (Rbac.policy_of_yaml yaml) in
      ok (Rbac.validate p);
      print_endline "✓ RBAC policy is valid";
      Printf.printf "  Roles: %d\n  Assignments: %d\n" (List.length p.roles) (List.length p.assignments);
      List.iter
        (fun (r : Rbac.role) ->
          Printf.printf "  • %s — permissions: [%s], resources: [%s]\n" r.name (String.concat ", " r.permissions)
            (String.concat ", " r.resources))
        p.roles
  | Some "odrl" ->
      let doc = ok (Odrl.document_of_yaml yaml) in
      print_endline "✓ ODRL document is valid";
      Printf.printf "  Policies: %d\n" (List.length doc);
      List.iter
        (fun (p : Odrl.odrl_policy) -> Printf.printf "  • %s (%s) — %d rules\n" p.uid p.policy_type (List.length p.rules))
        doc
  | Some "graph" ->
      let g = ok (Graph_policy.document_of_yaml yaml) in
      ok (Graph_policy.validate g);
      let nodes, edges, rules = Graph_policy.counts g in
      Printf.printf "✓ Graph policy is valid\n  Nodes: %d\n  Edges: %d\n  Rules: %d\n" nodes edges rules
  | _ -> die undetected

let () =
  match List.tl (Array.to_list Sys.argv) with
  | "check" :: rest -> check rest
  | "validate" :: rest -> validate rest
  | ("--version" | "-V") :: _ -> print_endline "typesec 0.14.0 (OxCaml)"
  | _ ->
      prerr_endline "Usage: typesec <check|validate> [OPTIONS]";
      exit 2
