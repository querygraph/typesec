(* Demonstrate the typed Grust + Zod policy boundary for graph policies.

   OxCaml port of examples/company_graph/graph_policy_schema.rs.

   This example does not need an external graph backend. It shows that Typesec
   accepts the author-friendly YAML policy, accepts the same shape as JSON,
   rejects graph facts that do not match the typed policy model, and can
   persist the validated graph through a typed backend path.

   What differs here:
   - The OxCaml port has no Grust. The policy loader, the engine, the company
     schema and the Cypher constraint DDL are the real port
     (Typesec.Graph_policy, Typesec_codegen); MemoryGraphStore,
     put_typed_graph, GraphSchema::validate_graph and the one Cypher
     MATCH ... SET ... RETURN mutation come from the example-local stand-in
     ../company_graph_grust_sail/graph_store.ml. *)

open Typesec
module G = Company_graph_support.Graph_store
module GP = Graph_policy

let policy_yaml = Company_graph_support.Company_policy.yaml

let policy_json =
  {|
{
  "graph_policy": {
    "graph": {
      "nodes": [
        { "id": "agent:hr-onboarding", "label": "Agent" },
        { "id": "role:hr_graph_writer", "label": "Role" },
        {
          "id": "employee:nia",
          "label": "Employee",
          "props": {
            "name": "Nia Patel",
            "title": "Senior Software Engineer",
            "department": "Engineering",
            "level": "IC4",
            "compensation_band": "ic4-4"
          }
        }
      ],
      "edges": [
        {
          "label": "HAS_ROLE",
          "from": "agent:hr-onboarding",
          "to": "role:hr_graph_writer"
        }
      ]
    },
    "rules": [
      {
        "subject_has_role": "role:hr_graph_writer",
        "action": "write",
        "resource": "employee/private/*",
        "where": {
          "target": {
            "resource_prefix": "employee/private/",
            "label": "Employee",
            "property_equals": { "level": "IC4" }
          }
        }
      }
    ]
  }
}
|}

(* The Rust `?` operator: report the error and stop. *)
let ok = function
  | Ok v -> v
  | Error e ->
      prerr_endline ("Error: " ^ e);
      exit 1

(* Rust `str::replace`: every occurrence. *)
let replace ~sub ~by s = Re.replace_string (Re.compile (Re.str sub)) ~by s

let contains s sub = Re.execp (Re.compile (Re.str sub)) s

let expect_error name yaml expected =
  match GP.document_of_yaml yaml with
  | Ok _ -> failwith "policy should be rejected"
  | Error err ->
      if not (contains err expected) then
        failwith (Printf.sprintf "expected %s error to contain '%s', got '%s'" name expected err);
      Printf.printf "%s rejected: %s\n" name err

let () =
  let yaml_doc = ok (GP.document_of_yaml policy_yaml) in
  (* `yaml_doc.graph_schema()` is `company_graph_schema()`. *)
  let schema = Typesec_codegen.company_graph_schema in
  Printf.printf "YAML policy accepted: %d typed nodes, %d typed edges, %d rules\n" (List.length yaml_doc.nodes)
    (List.length yaml_doc.edges) (List.length yaml_doc.rules);

  let json_doc = ok (GP.document_of_json policy_json) in
  Printf.printf "JSON policy accepted with the same typed loader: %d nodes, %d edges\n" (List.length json_doc.nodes)
    (List.length json_doc.edges);

  (* `GraphPolicyEngine::new(json_doc)`: validate, then evaluate. *)
  ok (GP.validate json_doc);
  let engine = GP.engine json_doc in
  let decision =
    engine.check_with_context ~subject:"agent:hr-onboarding" ~action:"write" ~resource:"employee/private/employee:nia"
      Policy.empty_context
  in
  assert (decision = Policy.Allow);
  print_endline "typed JSON policy grants HR write access to Nia's private employee node";

  let store = G.memory_store () in
  let applied_constraints = ok (Typesec_codegen.apply_company_graph_cypher_constraints ()) in
  G.apply_schema store applied_constraints.schema;
  assert (applied_constraints.report.created = 4);
  Printf.printf "Grust Cypher DDL applied %d company graph constraints before persistence\n" applied_constraints.report.created;

  let report = ok (G.put_typed_graph store schema (G.of_policy yaml_doc)) in
  Printf.printf "typed memory backend accepted the policy graph: %d nodes, %d edges\n" report.nodes report.edges;

  let cypher_update =
    ok
      (G.execute_mutation store schema
         "MATCH (n:Employee {id: 'employee:nia'}) SET n.title = 'Staff Software Engineer' RETURN n.id AS id, n.title AS title")
  in
  assert (cypher_update.columns = [ "id"; "title" ]);
  assert (cypher_update.rows = [ [ G.String "employee:nia"; G.String "Staff Software Engineer" ] ]);
  Printf.printf "authorized HR graph write can be expressed as Grust Cypher: %s\n"
    (G.debug (G.Seq (List.map (fun row -> G.Seq (List.map G.dbg_value row)) cypher_update.rows)));

  expect_error "unknown node label" (replace ~sub:"label: Role" ~by:"label: Group" policy_yaml) "unknown graph node label 'Group'";
  expect_error "extra employee property"
    (replace ~sub:"compensation_band: ic4-4" ~by:"compensation_band: ic4-4\n          clearance: confidential" policy_yaml)
    "Employee node 'employee:nia' validation failed";
  expect_error "invalid HAS_ROLE endpoint"
    (replace ~sub:"from: agent:hr-onboarding\n        to: role:hr_graph_writer"
       ~by:"from: employee:nia\n        to: role:hr_graph_writer" policy_yaml)
    "HAS_ROLE edge from node 'employee:nia' must have label 'Agent'";

  (* Point the first HAS_ROLE edge at an Employee and validate the typed graph
     directly against the backend schema. *)
  let invalid_graph = G.of_policy yaml_doc in
  let moved = ref false in
  let edges =
    List.map
      (fun (e : G.edge) ->
        if (not !moved) && e.e_label = "HAS_ROLE" then (
          moved := true;
          { e with from = "employee:nia" })
        else e)
      invalid_graph.edges
  in
  match G.validate_graph Typesec_codegen.company_graph_schema { invalid_graph with edges } with
  | Ok () -> failwith "typed backend schema should reject invalid edge endpoint"
  | Error err ->
      if not (contains err "edge 'HAS_ROLE' cannot start from node label 'Employee'") then
        failwith ("unexpected schema error: " ^ err);
      Printf.printf "typed backend schema rejected invalid graph: %s\n" err
