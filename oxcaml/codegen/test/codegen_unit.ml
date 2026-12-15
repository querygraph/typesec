(* Tests for Typesec_codegen: the ported codegen.rs unit tests, goldens taken
   from the Rust CLI / oracle (golden/README), the Cypher DDL registry rules,
   and the OCaml target's refusals. differential.py is the broad check. *)

let failures = ref 0
let check name cond = if not cond then (incr failures; Printf.printf "FAIL %s\n%!" name)

let eq name a b =
  if a <> b then (incr failures; Printf.printf "FAIL %s:\n  got      %S\n  expected %S\n%!" name a b)

let read path = In_channel.with_open_bin path In_channel.input_all
let policy yaml = match Typesec.Rbac.policy_of_yaml yaml with Ok p -> p | Error e -> failwith e

let contains hay needle = Typesec.Utf8.contains ~haystack:hay ~needle

(* codegen/tests.rs *)
let yaml =
  {|
roles:
  - name: analyst
    permissions: [read, read_sensitive]
    resources: ["reports/*"]
  - name: admin
    inherits: [analyst]
    permissions: [write, delete]
    resources: ["*"]
assignments: []
|}

let generates_rust_structs () =
  let code = Typesec_codegen.rust (policy yaml) in
  check "struct Analyst" (contains code "pub struct Analyst");
  check "struct Admin" (contains code "pub struct Admin");
  check "name analyst" (contains code "fn name() -> &'static str { \"analyst\" }");
  check "admin inherits" (contains code "read_sensitive")

let pascal_case_conversion () =
  eq "data_analyst" (Typesec_codegen.pascal_case "data_analyst") "DataAnalyst";
  eq "deploy-bot" (Typesec_codegen.pascal_case "deploy-bot") "DeployBot";
  eq "admin" (Typesec_codegen.pascal_case "admin") "Admin";
  (* Unicode to_uppercase, multi-char expansions included *)
  eq "sharp s" (Typesec_codegen.pascal_case "\xc3\x9fx_\xc5\x89") "SSx\xca\xbcN";
  eq "empty parts" (Typesec_codegen.pascal_case "__a--b_") "AB"

let goldens () =
  eq "rbac-example.rs" (Typesec_codegen.rust (policy (read "golden/rbac-example.yaml"))) (read "golden/rbac-example.rs");
  let pretty v = Typesec_codegen.Graph_schema.(pretty v) in
  let app = match Typesec_codegen.apply_company_graph_cypher_constraints () with Ok a -> a | Error e -> failwith e in
  let ddl =
    String.concat "\n"
      [
        pretty (Typesec_codegen.Graph_schema.to_json Typesec_codegen.company_graph_schema);
        Typesec_codegen.company_graph_cypher_constraints;
        pretty (Typesec_codegen.application_json app);
        "";
      ]
  in
  eq "company_graph_ddl.txt" ddl (read "golden/company_graph_ddl.txt");
  check "created 4" (app.report.created = 4)

let cycle_truncates () =
  (* generate_rust does not validate; a cycle stops the walk where Rust's does *)
  let p = policy "roles:\n  - {name: a, permissions: [read], inherits: [b]}\n  - {name: b, permissions: [write], inherits: [a]}\n" in
  check "cycle a" (contains (Typesec_codegen.rust p) "&[\"read\", \"write\"]")

let generate_command () =
  let dir = Filename.get_temp_dir_name () in
  let out = Filename.concat dir (Printf.sprintf "codegen_unit_%d.rs" (Unix.getpid ())) in
  (match Typesec_codegen.generate ~yaml:(read "golden/rbac-example.yaml") ~out () with
  | Ok line -> eq "message" line ("\xe2\x9c\x93 Generated 4 role structs \xe2\x86\x92 " ^ out)
  | Error e -> check ("generate: " ^ e) false);
  eq "written" (read out) (read "golden/rbac-example.rs");
  Sys.remove out;
  let err yaml expected =
    match Typesec_codegen.generate ~yaml ~out:"/nonexistent-dir/x.rs" () with
    | Ok _ -> check ("expected error " ^ expected) false
    | Error e -> eq "error" e expected
  in
  err "roles:\n  - {name: a, inherits: [ghost]}\n" "role 'a' inherits from unknown role 'ghost'";
  err "roles:\n  - {name: a, inherits: [a]}\n" "circular inheritance detected for role 'a'";
  err "roles: []\n" "No such file or directory (os error 2)"

let ddl_registry () =
  let open Typesec_codegen in
  let schema = company_graph_schema in
  let r0 = registry_of_schema schema in
  let apply r s = apply_cypher_ddl schema r s in
  match apply r0 company_graph_cypher_constraints with
  | Error e -> check ("apply: " ^ e) false
  | Ok (_, r1) ->
      (match apply r1 company_graph_cypher_constraints with
      | Ok (a, _) -> check "re-apply skips" (a.report.skipped = 4 && a.report.created = 0)
      | Error e -> check ("re-apply: " ^ e) false);
      let expect_error s msg =
        match apply r1 s with Ok _ -> check ("accepted: " ^ s) false | Error e -> eq s e msg
      in
      expect_error "CREATE CONSTRAINT agent_id FOR (n:Agent) REQUIRE n.id IS UNIQUE"
        "Cypher execution error: constraint 'agent_id' already exists";
      expect_error "DROP CONSTRAINT nope" "Cypher execution error: constraint 'nope' does not exist";
      expect_error "  // only a comment\n" "Cypher syntax error: Cypher DDL statement is empty";
      expect_error "CREATE CONSTRAINT x FOR (n:A) REQUIRE m.id IS UNIQUE"
        "Cypher syntax error: constraint predicate variable 'm' does not match pattern variable 'n'";
      expect_error "CREATE INDEX i FOR (n:A) ON (n.x)"
        "Cypher syntax error: CREATE DDL other than CONSTRAINT is not supported by the OxCaml port";
      (* an error anywhere leaves the registry untouched: all or nothing *)
      (match apply r1 "DROP CONSTRAINT agent_id; DROP CONSTRAINT nope" with
      | Ok _ -> check "batch should fail" false
      | Error _ -> ());
      match apply r1 "DROP CONSTRAINT agent_id IF EXISTS; DROP CONSTRAINT agent_id IF EXISTS; CREATE CONSTRAINT FOR ()-[r:HAS_ROLE]-() ASSERT r.since IS NOT NULL" with
      | Ok (a, _) ->
          check "drop/missing/anonymous" (a.report.dropped = 1 && a.report.missing = 1 && a.report.created = 1);
          check "edge constraint last"
            (List.exists (fun (c : Graph_schema.graph_constraint) -> c.kind = Edge_property_required && c.label = "HAS_ROLE") a.schema.constraints)
      | Error e -> check ("drop: " ^ e) false

let ocaml_refusals () =
  let refused yaml = match Typesec_codegen.ocaml (policy yaml) with Error _ -> true | Ok _ -> false in
  check "digit start" (refused "roles:\n  - {name: 1st}\n");
  check "non-ascii" (refused "roles:\n  - {name: caf\xc3\xa9}\n");
  check "empty" (refused "roles:\n  - {name: \"\"}\n");
  check "collision" (refused "roles:\n  - {name: a_b}\n  - {name: a-b}\n");
  check "ok" (not (refused yaml))

let () =
  generates_rust_structs ();
  pascal_case_conversion ();
  goldens ();
  cycle_truncates ();
  generate_command ();
  ddl_registry ();
  ocaml_refusals ();
  if !failures > 0 then (Printf.printf "%d failures\n" !failures; exit 1) else print_endline "codegen unit tests passed"
