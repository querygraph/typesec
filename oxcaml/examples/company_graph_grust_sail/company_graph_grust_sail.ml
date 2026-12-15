(* Secure company graph writer using Typesec capabilities and Grust with Sail.

   OxCaml port of examples/company_graph/company_graph_grust_sail.rs.

   The Rust example, when a Sail SparkConnect server is listening on
   127.0.0.1:50051, bootstraps the Grust Sail backend, applies the company
   graph schema, and writes the graph through Grust's typed backend path. If
   Sail is offline, it still demonstrates policy enforcement and validates
   the graph against the schema that would be persisted.

   What differs here: the OxCaml port has no Grust and no Sail client. The
   policy side (GraphPolicyEngine, SecureAgent, typed capabilities) is the
   real port; the graph builder and schema validation come from the
   example-local stand-in in graph_store.ml, checked against the ported
   company schema (Typesec_codegen.company_graph_schema). When Sail *is*
   listening, this program says that it cannot write to it instead of
   pretending it did. *)

open Typesec
module G = Company_graph_support.Graph_store

(* Resource types. Each Rust `impl Resource for X` becomes a phantom type and
   its runtime kind; a [(Perm.write, employee_node) Capability.t] cannot be
   passed where a [(Perm.write, relationship) Capability.t] is expected. *)

type company_graph
type employee_node
type relationship
type employee_network

let company_graph_kind : company_graph Resource.kind = Resource.new_kind "CompanyGraphResource"
let employee_node_kind : employee_node Resource.kind = Resource.new_kind "EmployeeNodeResource"
let relationship_kind : relationship Resource.kind = Resource.new_kind "RelationshipResource"
let employee_network_kind : employee_network Resource.kind = Resource.new_kind "EmployeeNetworkResource"

let company_graph id = Resource.make company_graph_kind id

module Employee_node = struct
  let public employee_id = Resource.make employee_node_kind ("employee/public/" ^ employee_id)
  let private_ employee_id = Resource.make employee_node_kind ("employee/private/" ^ employee_id)
  let executive employee_id = Resource.make employee_node_kind ("employee/executive/" ^ employee_id)
end

let reports_to from to_ = Resource.make relationship_kind (Printf.sprintf "relationship/reports_to/%s/%s" from to_)
let org_chart () = Resource.make employee_network_kind "network/org-chart"

type employee = { id : string; name : string; title : string; department : string; level : string; compensation_band : string }

(* Each graph mutation demands the matching capability as a typed argument:
   [add_employee_node (cap : (Perm.write, relationship) Capability.t) ...]
   is rejected by the type checker (relationship is not compatible with
   employee_node), as Rust rejects a Capability<CanWrite,
   RelationshipResource> there. *)
let add_employee_node (_cap : (Perm.write, employee_node) Capability.t) builder e =
  let node_id =
    G.add_node builder ~label:"Employee" ~id:e.id
      [ ("name", e.name); ("title", e.title); ("department", e.department); ("level", e.level); ("compensation_band", e.compensation_band) ]
  in
  assert (node_id = e.id)

let add_reports_to_relationship (_cap : (Perm.write, relationship) Capability.t) builder employee manager =
  let written =
    G.add_edge builder ~label:"REPORTS_TO" ~from:employee.id ~to_:manager.id [ ("visibility", "employee-network"); ("source", "hris") ]
  in
  assert written

let inspect_sensitive_network (_cap : (Perm.read_sensitive, employee_network) Capability.t) (graph : G.graph) =
  Printf.printf "executive network view: %d employee nodes, %d relationships\n" (List.length graph.nodes) (List.length graph.edges)

let sail_listening () =
  let sock = Unix.socket Unix.PF_INET Unix.SOCK_STREAM 0 in
  Fun.protect ~finally:(fun () -> Unix.close sock) (fun () ->
      match Unix.connect sock (Unix.ADDR_INET (Unix.inet_addr_loopback, 50051)) with
      | () -> true
      | exception Unix.Unix_error _ -> false)

let persist_graph_to_sail (_cap : (Perm.write, company_graph) Capability.t) graph =
  let schema = Typesec_codegen.company_graph_schema in
  match G.validate_graph schema graph with
  | Error e -> Error e
  | Ok () ->
      if not (sail_listening ()) then
        print_endline "Sail is not listening on 127.0.0.1:50051; typed schema validation passed, skipping backend write."
      else
        (* Rust: SailGraphStore::connect + bootstrap + clear + put_typed_graph. *)
        print_endline
          "Sail is listening on 127.0.0.1:50051, but the OxCaml port has no Grust Sail backend; typed schema validation passed, skipping backend write.";
      Ok ()

let request_write_cap agent resource = Typesec_agent.Secure_agent.request_capability agent Perm.write resource

(* The Rust `?` operator: report the error and stop. *)
let ok to_string = function
  | Ok v -> v
  | Error e ->
      prerr_endline ("Error: " ^ to_string e);
      exit 1

let cap_ok r = ok Capability.error_to_string r
let expect_err what = function Ok _ -> failwith what | Error e -> Capability.error_to_string e

let () =
  let engine = Graph_policy.engine (ok Fun.id (Graph_policy.of_yaml Company_graph_support.Company_policy.yaml)) in
  let agent subject =
    ok Typestate.error_to_string
      (Typesec_agent.Secure_agent.authenticate_unverified (Typesec_agent.Secure_agent.create engine)
         (Typestate.credentials ~subject ~token:"tok"))
  in
  let executive = agent "agent:executive-chief" in
  let hr = agent "agent:hr-onboarding" in
  let employee_self_service = agent "agent:employee-nia" in

  let evelyn =
    { id = "employee:evelyn"; name = "Evelyn Chen"; title = "Chief Executive Officer"; department = "Executive"; level = "Executive"; compensation_band = "exec-1" }
  in
  let priya = { id = "employee:priya"; name = "Priya Raman"; title = "VP Engineering"; department = "Engineering"; level = "VP"; compensation_band = "vp-2" } in
  let marco =
    { id = "employee:marco"; name = "Marco Silva"; title = "Engineering Manager"; department = "Engineering"; level = "M2"; compensation_band = "m2-3" }
  in
  let nia =
    { id = "employee:nia"; name = "Nia Patel"; title = "Senior Software Engineer"; department = "Engineering"; level = "IC4"; compensation_band = "ic4-4" }
  in
  let omar = { id = "employee:omar"; name = "Omar Haddad"; title = "Data Engineer"; department = "Data"; level = "IC3"; compensation_band = "ic3-2" } in

  let builder = G.builder () in

  print_endline "executive builds the executive node";
  let exec_node_cap = cap_ok (request_write_cap executive (Employee_node.executive evelyn.id)) in
  add_employee_node exec_node_cap builder evelyn;

  print_endline "HR writes non-executive employee nodes";
  List.iter
    (fun employee ->
      let cap = cap_ok (request_write_cap hr (Employee_node.private_ employee.id)) in
      add_employee_node cap builder employee)
    [ priya; marco; nia; omar ];

  print_endline "HR writes REPORTS_TO relationships";
  List.iter
    (fun (employee, manager) ->
      let rel = reports_to employee.id manager.id in
      let cap = cap_ok (request_write_cap hr rel) in
      add_reports_to_relationship cap builder employee manager)
    [ (priya, evelyn); (marco, priya); (nia, marco); (omar, marco) ];

  print_endline "employee self-service updates only their public profile";
  let nia_public = cap_ok (request_write_cap employee_self_service (Employee_node.public nia.id)) in
  add_employee_node nia_public builder nia;

  print_endline "attempting denied writes and reads";
  let denied_exec_write =
    expect_err "HR must not write executive-only node data" (request_write_cap hr (Employee_node.executive evelyn.id))
  in
  Printf.printf "HR executive-node write denied: %s\n" denied_exec_write;

  let network = org_chart () in
  let denied_network_read =
    expect_err "employees must not read full sensitive org network"
      (Typesec_agent.Secure_agent.request_capability employee_self_service Perm.read_sensitive network)
  in
  Printf.printf "employee sensitive-network read denied: %s\n" denied_network_read;

  let graph = G.build builder in
  let executive_network_cap = cap_ok (Typesec_agent.Secure_agent.request_capability executive Perm.read_sensitive network) in
  inspect_sensitive_network executive_network_cap graph;

  let graph_resource = company_graph "company/acme/org-graph" in
  let graph_write_cap = cap_ok (request_write_cap executive graph_resource) in
  ok Fun.id (persist_graph_to_sail graph_write_cap graph);

  Printf.printf "company graph is ready: %s\n" (G.debug_pretty (G.dbg_graph graph))
