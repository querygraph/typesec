(** RBAC policy code generation ([typesec generate]) and the company graph
    schema / Cypher DDL helpers of [typesec_rbac::graph_policy].

    [rust] is byte-identical to [typesec_rbac::codegen::generate_rust];
    [ocaml] emits the OCaml counterpart (role variants and [Typesec.Perm]
    witnesses). *)

val rust : Typesec.Rbac.policy -> string
(** [generate_rust]: does not validate (a cycle truncates a role's flattened
    lists exactly where the Rust walk stops). *)

val ocaml : Typesec.Rbac.policy -> (string, string) result
(** The OCaml module for the policy. [Error] when a role name does not become
    an OCaml module name under the Rust generator's PascalCase rule, or two
    roles become the same module. *)

val pascal_case : string -> string
(** [to_pascal_case] of codegen.rs (Unicode [to_uppercase] of each part's
    first char). *)

type target = Generate.target = Rust | Ocaml

val generate : ?target:target -> yaml:string -> out:string -> unit -> (string, string) result
(** The [generate] subcommand after reading [--policy]: parse the RBAC YAML,
    validate it, write the generated source to [out], and return the line to
    print ("✓ Generated N role structs → out"). [Error msg] is what the Rust
    CLI prints after ["Error: "]. Default target: [Rust]. *)

(** The company graph schema (grust [GraphSchema]) and its serde JSON. *)
module Graph_schema : sig
  type field_type = Graph_schema.field_type = String_t
  type field = Graph_schema.field = { name : string; ty : field_type; required : bool }
  type node_type = Graph_schema.node_type = { label : string; fields : field list }

  type edge_type = Graph_schema.edge_type = {
    label : string;
    from : string list;
    to_ : string list;
    fields : field list;
    directed : bool;
    uniqueness : string;
  }

  type constraint_kind = Graph_schema.constraint_kind =
    | Node_property_unique
    | Node_property_required
    | Edge_property_unique
    | Edge_property_required

  type graph_constraint = Graph_schema.graph_constraint = { kind : constraint_kind; label : string; key : string }
  type t = Graph_schema.t = { nodes : node_type list; edges : edge_type list; constraints : graph_constraint list }

  val to_json : t -> Typesec.Json.t
  val pretty : Typesec.Json.t -> string
  (** [serde_json::to_string_pretty]. *)
end

val company_graph_schema : Graph_schema.t
val company_graph_cypher_constraints : string

type report = Cypher_registry.report = { created : int; skipped : int; dropped : int; missing : int }
type application = Cypher_registry.application = { schema : Graph_schema.t; report : report }

val apply_company_graph_cypher_constraints : unit -> (application, string) result
(** Parse and apply the constraint script to a registry seeded from the
    company schema; the schema carries the resulting constraints. No graph
    store is written (the port has none). *)

val application_json : application -> Typesec.Json.t
(** serde JSON of grust's [CypherSchemaApplication]. *)

type registry
(** grust-cypher's [CypherConstraintRegistry] (constraints only). *)

val registry_of_schema : Graph_schema.t -> registry

val apply_cypher_ddl : Graph_schema.t -> registry -> string -> (application * registry, string) result
(** [apply_cypher_ddl_to_schema] minus the store write, for the DDL subset in
    cypher_ddl.ml; all-or-nothing. *)

val io_error_message : Unix.error -> string
(** Rust's [io::Error] display ("<strerror> (os error N)") for common errors. *)
