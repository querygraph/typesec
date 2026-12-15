(* typesec-macro/src/tests.rs: the name rule and policy expansion errors,
   called directly as the Rust tests call `pascal_to_snake` / `policy_impl`. *)

let failures = ref 0
let check name cond = if not cond then (incr failures; Printf.printf "FAIL %s\n%!" name)
let contains hay needle =
  let n = String.length needle in
  let rec go i = i + n <= String.length hay && (String.sub hay i n = needle || go (i + 1)) in
  go 0

let converts_pascal_case_role_names_to_snake_case () =
  List.iter
    (fun (a, b) -> check (a ^ " -> " ^ b) (Typesec_ppx.pascal_to_snake a = b))
    [ ("AnalystReadOnly", "analyst_read_only"); ("AITrainer", "ai_trainer"); ("HTTPAuditLog", "http_audit_log");
      ("Reader", "reader");
      (* beyond the Rust tests: digits, dashes, existing underscores, non-ASCII *)
      ("Data2Lake", "data2_lake"); ("V2", "v2"); ("Deploy-Bot", "deploy_bot"); ("A_B", "a_b"); ("Ab-_C", "ab__c");
      ("\xc3\x89taB", "\xc3\x89ta_b"); ("ABC", "abc"); ("ABCd", "ab_cd"); ("", "") ]

let expect_error src needle =
  match Typesec_ppx.policy_roles src with
  | Ok _ -> check ("accepted: " ^ src) false
  | Error (m, _, _) -> check (Printf.sprintf "%S contains %S" m needle) (contains m needle)

let policy_macro_rejects_unknown_parent_role () =
  expect_error {| role Writer extends Reader { can [write] on ["docs/*"]; } |} "unknown role `Reader`"

let policy_macro_rejects_cyclic_inheritance () =
  expect_error
    {| role Reader extends Writer { can [read] on ["docs/*"]; } role Writer extends Reader { can [write] on ["docs/*"]; } |}
    "circular role inheritance"

let error_offsets_point_at_the_token () =
  let src = {| role Reader { can [read, raed] on ["docs/*"]; } |} in
  match Typesec_ppx.policy_roles src with
  | Error (_, a, b) -> check "offset" (String.sub src a (b - a) = "raed")
  | Ok _ -> check "raed accepted" false

let rust_lexing () =
  match Typesec_ppx.policy_roles {| /* a /* nested */ comment */ role R { can [] on [r#"a"b"#, "\u{e9}\x41\n\
       c", "\"q\""] } |} with
  | Ok [ (_, "r", [], [ "a\"b"; "\xc3\xa9A\nc"; "\"q\"" ]) ] -> ()
  | Ok _ -> check "rust literals" false
  | Error (m, _, _) -> check ("rust literals: " ^ m) false

let () =
  converts_pascal_case_role_names_to_snake_case ();
  policy_macro_rejects_unknown_parent_role ();
  policy_macro_rejects_cyclic_inheritance ();
  error_offsets_point_at_the_token ();
  rust_lexing ();
  if !failures > 0 then (Printf.printf "%d failures\n" !failures; exit 1) else print_endline "ppx unit tests passed"
