let rust = Rust_gen.generate
let ocaml = Ocaml_gen.generate
let pascal_case = Rust_text.pascal_case

type target = Generate.target = Rust | Ocaml

let generate = Generate.run

module Graph_schema = Graph_schema

let company_graph_schema = Graph_schema.company
let company_graph_cypher_constraints = Cypher_ddl.company_graph_cypher_constraints

type report = Cypher_registry.report = { created : int; skipped : int; dropped : int; missing : int }
type application = Cypher_registry.application = { schema : Graph_schema.t; report : report }

let apply_company_graph_cypher_constraints = Cypher_registry.apply_company_graph_cypher_constraints
let application_json = Cypher_registry.application_json

type registry = Cypher_registry.t

let registry_of_schema = Cypher_registry.of_schema
let apply_cypher_ddl = Cypher_registry.apply
let io_error_message = Generate.os_error
