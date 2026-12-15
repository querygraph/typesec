(* Unit tests for the OxCaml port, plus a replay of the Lean model's goldens
   (proofs/lean/golden): the permission lattice and every combinator
   strategy must agree with the verified model exactly, as the Rust
   conformance test requires of the Rust core. *)

open Typesec

let failures = ref 0

let check name cond =
  if not cond then begin
    incr failures;
    Printf.printf "FAIL %s\n%!" name
  end

let eq name pp a b = if a <> b then (incr failures; Printf.printf "FAIL %s: got %s, expected %s\n%!" name (pp a) (pp b))
let str s = s
let golden_dir () =
  let rec up dir n =
    let candidate = Filename.concat dir "proofs/lean/golden" in
    if Sys.file_exists candidate then candidate
    else if n = 0 then failwith "proofs/lean/golden not found"
    else up (Filename.dirname dir) (n - 1)
  in
  up (Sys.getcwd ()) 8

let lines path = In_channel.with_open_bin path In_channel.input_lines |> List.filter (fun l -> l <> "")
let json_of l = match Json.parse l with Ok v -> v | Error e -> failwith e
let get_s k v = Option.get (Json.get_string k v)

(* ---- Lean goldens ------------------------------------------------------ *)

let lattice_golden () =
  let rows = List.map json_of (lines (Filename.concat (golden_dir ()) "lattice.jsonl")) in
  let perms = List.filter_map (Json.get_string "permission") rows in
  let edges = List.filter_map (fun r -> match (Json.get_string "higher" r, Json.get_string "lower" r) with Some h, Some l -> Some (h, l) | _ -> None) rows in
  let ours = [ Perm.(name read); Perm.(name write); Perm.(name delete); Perm.(name execute); Perm.(name delegate);
               Perm.(name read_internal); Perm.(name read_sensitive); Perm.(name read_secret); Perm.(name write_sensitive);
               Perm.(name declassify); Perm.(name ai_infer); Perm.(name ai_train); Perm.(name ai_exfiltrate) ] in
  eq "lattice permissions" (String.concat ",") (List.sort compare ours) (List.sort compare perms);
  eq "lattice edges" (fun e -> string_of_int (List.length e)) Perm.edges edges

let result_of v =
  match get_s "kind" v with
  | "allow" -> Policy.Allow
  | "deny" -> Policy.Deny (get_s "reason" v)
  | _ -> (
      match Utf8.split_once ~sep:": " (get_s "reason" v) with
      | Some (engine, reason) -> Policy.delegate engine reason
      | None -> Policy.delegate "" (get_s "reason" v))

let combinator_golden () =
  let strategy = function
    | "AllowIfAll" -> Combinator.Allow_if_all | "AllowIfAny" -> Combinator.Allow_if_any
    | "DenyOverrides" -> Combinator.Deny_overrides | _ -> Combinator.Priority_order
  in
  let rows = lines (Filename.concat (golden_dir ()) "combinators.jsonl") in
  List.iteri
    (fun i l ->
      let v = json_of l in
      let inputs = List.map result_of (Option.get (Option.bind (Json.get "inputs" v) Json.as_array)) in
      let got = Combinator.combine (strategy (get_s "strategy" v)) (List.to_seq inputs) in
      let want = result_of (Option.get (Json.get "output" v)) in
      eq (Printf.sprintf "combinator golden line %d" (i + 1)) Policy.to_string got want)
    rows;
  check "combinator goldens present" (List.length rows > 1000)

(* ---- modules ----------------------------------------------------------- *)

let glob () =
  let m p v = match Glob.compile p ~kind:"t" with Ok g -> Glob.matches g v | Error _ -> false in
  check "glob star" (m "reports/*" "reports/q1");
  check "glob star stops at /" (not (m "reports/*" "reports/q1/x"));
  check "glob recursive" (m "a/**" "a/b/c");
  check "glob recursive middle" (m "a/**/b" "a/x/y/b");
  check "glob recursive empty" (m "a/**/b" "a/b");
  check "glob class" (m "[a-c]x" "bx" && not (m "[a-c]x" "dx"));
  check "glob negated class" (m "[!a]x" "bx" && not (m "[!a]x" "ax"));
  check "glob any is everything" (m "*" "a/b/c");
  eq "glob error" str
    (match Glob.compile "a***" ~kind:"resource" with Error e -> e | Ok _ -> "ok")
    "invalid resource pattern 'a***': Pattern syntax error near position 3: wildcards are either regular `*` or recursive `**`"

let json () =
  let r s = match Json.parse s with Ok v -> Json.to_string v | Error e -> "error: " ^ e in
  eq "json floats" str (r "[1.0,1e21,0.1,1e-7,1e15,1e16,-0,100e-2]") "[1.0,1e+21,0.1,1e-7,1000000000000000.0,1e+16,-0.0,1.0]";
  eq "json big ints" str (r "[18446744073709551615,18446744073709551616]") "[18446744073709551615,1.8446744073709552e+19]";
  eq "json sorted keys, last duplicate wins" str (r {|{"b":1,"a":2,"b":3}|}) {|{"a":2,"b":3}|};
  eq "json escapes" str (r {|"\u0001\né"|}) "\"\\u0001\\né\"";
  eq "json lone surrogate" str (r {|"\ud800"|}) "error: unexpected end of hex escape at line 1 column 8";
  eq "json trailing comma" str (r "[1,]") "error: trailing comma at line 1 column 4"

let rfc3339 () =
  eq "rfc3339 epoch" (fun o -> Option.fold ~none:"none" ~some:string_of_float o) (Rfc3339.parse "1970-01-01T00:00:00Z") (Some 0.0);
  eq "rfc3339 offset" (fun o -> Option.fold ~none:"none" ~some:string_of_float o) (Rfc3339.parse "1970-01-01T01:00:00+01:00") (Some 0.0);
  check "rfc3339 bad date" (Rfc3339.parse "2023-02-30T00:00:00Z" = None);
  check "rfc3339 no zone" (Rfc3339.parse "2023-01-01T00:00:00" = None)

let capability () =
  let allow_all : Policy.engine = { check_with_context = (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.Allow) } in
  let deny_all : Policy.engine = { check_with_context = (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.Deny "no") } in
  let minted : ((Perm.read_secret, unit) Capability.t, _) result = Capability.mint Perm.read_secret allow_all ~subject:"s" ~resource:"r" () in
  (match minted with
   | Ok cap ->
       let weak = Capability.weaken Perm.read_secret_read Perm.read cap in
       eq "weakened permission" str (Capability.permission_name weak) "read";
       let v = Secure_value.wrap Secure_value.secret ~resource:"r" 42 in
       check "reveal secret with read_secret" (Secure_value.reveal Secure_value.read_secret_secret cap v = Ok 42);
       let other = Secure_value.wrap Secure_value.secret ~resource:"other" 1 in
       check "reveal refuses another resource" (Result.is_error (Secure_value.reveal Secure_value.read_secret_secret cap other))
   | Error _ -> check "mint allow" false);
  let denied : ((Perm.read, unit) Capability.t, _) result = Capability.mint Perm.read deny_all ~subject:"s" ~resource:"r" () in
  check "mint deny" (match denied with Error (Capability.Denied "no") -> true | _ -> false)

let tool_paths () =
  let ok v = Tool_guard.check_path_value v = Ok () in
  check "path plain" (ok "code/a.rs");
  check "path scheme" (ok "https://host/x");
  check "path dotdot" (not (ok "code/../x"));
  check "path dot" (not (ok "./x"));
  check "path empty segment" (not (ok "a//b"));
  check "path backslash" (not (ok "a\\b"));
  check "path control" (not (ok "a\001b"))

let memory () =
  let yaml = "roles:\n  - name: k\n    permissions: [read, write, delete]\n    resources: [\"memory/**\"]\nassignments:\n  - subject: a\n    roles: [k]\n" in
  let engine = Rbac.engine (Result.get_ok (Rbac.of_yaml yaml)) in
  let r = Memory.router ~max_clearance:Memory.Secret engine in
  let space = "memory/u/p" in
  let id = Result.get_ok (Memory.handle_remember r ~subject:"a" ~space ~text:"Likes TEA" ~kind:None) in
  check "memory id shape" (String.length id = 44 && Utf8.starts_with ~prefix:"mem-" id);
  let hits, red = Result.get_ok (Memory.handle_recall r ~subject:"a" ~space ~query:(Some "tea") ~clearance:None ~purpose:None) in
  check "memory recall hit" (List.length hits = 1 && red = []);
  let hits, red = Result.get_ok (Memory.handle_recall r ~subject:"a" ~space ~query:None ~clearance:(Some "public") ~purpose:None) in
  check "memory redacted listing" (hits = [] && List.length red = 1);
  let hits, red = Result.get_ok (Memory.handle_recall r ~subject:"a" ~space ~query:(Some "tea") ~clearance:(Some "public") ~purpose:None) in
  check "memory suppressed content query" (hits = [] && red = []);
  check "memory denied" (Result.is_error (Memory.handle_remember r ~subject:"b" ~space ~text:"x" ~kind:None));
  check "memory forget" (Memory.handle_forget r ~subject:"a" ~space ~ids:[ id; id ] = Ok [ id ])

let () =
  lattice_golden ();
  combinator_golden ();
  glob ();
  json ();
  rfc3339 ();
  capability ();
  tool_paths ();
  memory ();
  if !failures > 0 then (Printf.printf "%d failures\n" !failures; exit 1) else print_endline "all unit tests passed"
