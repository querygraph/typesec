(* `typesec check`, `typesec validate` and `typesec replay`
   (`commands/{check,validate,replay}.rs`). *)

open Typesec
open Common

let print_json ~subject ~action ~resource ~fmt ~purpose result =
  let s v = Json.String v in
  let opt k = function Some v -> [ (k, s v) ] | None -> [] in
  let decision, allowed, tail =
    match result with
    | Policy.Allow -> ("allow", true, [])
    | Policy.Deny r -> ("deny", false, [ ("reason", s r) ])
    | Policy.Delegate d ->
        ("delegate", false, [ ("delegate_to", s d.engine); ("delegate_engine", s d.engine) ] @ opt "delegate_context" d.context)
  in
  print_endline
    (Json.pretty_fields
       ([ ("decision", s decision); ("allowed", Json.Bool allowed); ("subject", s subject); ("action", s action);
          ("resource", s resource) ]
       @ opt "format" fmt @ opt "purpose" purpose @ tail))

let print_human ~subject ~action ~resource = function
  | Policy.Allow -> Printf.printf "✓ ALLOW\n  Subject:  %s\n  Action:   %s\n  Resource: %s\n" subject action resource
  | Policy.Deny r ->
      Printf.printf "✗ DENY\n  Subject:  %s\n  Action:   %s\n  Resource: %s\n  Reason:   %s\n" subject action resource r
  | Policy.Delegate d ->
      Printf.printf "→ DELEGATE to: %s\n  Reason:   %s\n" d.engine d.reason;
      Option.iter (Printf.printf "  Context:  %s\n") d.context;
      print_endline "  (no definitive answer from this engine)"

(* Returns the exit code. *)
let check (p : Clap.parsed) =
  let v k = Option.get (Clap.get p k) in
  let subject = v "subject" and action = v "action" and resource = v "resource" in
  let purpose = Clap.get p "purpose" in
  let fmt, engine = load_policy ~format:(Clap.get p "format") (v "policy") in
  let result = Policy.check engine ~subject ~action ~resource (request_context purpose) in
  Option.iter
    (fun path ->
      match Decisions.append path (Decisions.make ~subject ~action ~resource ~purpose result) with
      | Ok () -> ()
      | Error chain -> raise (Failed chain))
    (Clap.get p "audit-log");
  if Clap.has p "json" then print_json ~subject ~action ~resource ~fmt ~purpose result
  else print_human ~subject ~action ~resource result;
  code_for_result result

let validate (p : Clap.parsed) =
  let yaml = read_or_fail (Option.get (Clap.get p "policy")) in
  (match detect_format (Clap.get p "format") yaml with
  | Some "rbac" ->
      let pol = ok (Rbac.policy_of_yaml yaml) in
      ok (Rbac.validate pol);
      print_endline "✓ RBAC policy is valid";
      Printf.printf "  Roles: %d\n  Assignments: %d\n" (List.length pol.roles) (List.length pol.assignments);
      List.iter
        (fun (r : Rbac.role) ->
          Printf.printf "  • %s — permissions: [%s], resources: [%s]\n" r.name (String.concat ", " r.permissions)
            (String.concat ", " r.resources))
        pol.roles
  | Some "odrl" ->
      let doc = ok (Odrl.document_of_yaml yaml) in
      print_endline "✓ ODRL document is valid";
      Printf.printf "  Policies: %d\n" (List.length doc);
      List.iter
        (fun (pol : Odrl.odrl_policy) ->
          Printf.printf "  • %s (%s) — %d rules\n" pol.uid pol.policy_type (List.length pol.rules))
        doc
  | Some "graph" ->
      let g = ok (Graph_policy.document_of_yaml yaml) in
      ok (Graph_policy.validate g);
      let nodes, edges, rules = Graph_policy.counts g in
      Printf.printf "✓ Graph policy is valid\n  Nodes: %d\n  Edges: %d\n  Rules: %d\n" nodes edges rules
  | _ -> fail undetected);
  0

let replay (p : Clap.parsed) =
  let _, engine = load_policy ~format:(Clap.get p "format") (Option.get (Clap.get p "policy")) in
  let log_path = Option.get (Clap.get p "log") in
  let log = context ("failed to read decision log " ^ log_path) (read_file log_path) in
  let records =
    String.split_on_char '\n' log
    |> List.map (fun l -> if String.ends_with ~suffix:"\r" l then String.sub l 0 (String.length l - 1) else l)
    |> List.filter (fun l -> Utf8.trim l <> "")
    |> List.map (fun l -> context "malformed decision log line" (Decisions.of_line l))
  in
  let replayed, changes = Decisions.replay engine records in
  if Clap.has p "json" then List.iter (fun c -> print_endline (Decisions.change_to_line c)) changes
  else begin
    List.iter
      (fun (c : Decisions.change) ->
        Printf.printf "CHANGED %s → %s  %s %s %s%s\n" c.record.decision c.new_decision c.record.subject c.record.action
          c.record.resource
          (match c.new_reason with Some r -> Printf.sprintf "  (%s)" r | None -> ""))
      changes;
    Printf.printf "%d decision(s) replayed, %d changed\n" replayed (List.length changes)
  end;
  if changes = [] then 0 else 1
