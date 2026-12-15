(* The company graph schema of `typesec_rbac::graph_policy::schema`
   (`company_graph_schema`), as grust's `GraphSchema` value, with its serde
   JSON shape so it prints byte-identically to `serde_json::to_string_pretty`. *)

type field_type = String_t (* grust's FieldType::String; the only type the schema uses *)
type field = { name : string; ty : field_type; required : bool }
type node_type = { label : string; fields : field list }

type edge_type = {
  label : string;
  from : string list;
  to_ : string list;
  fields : field list;
  directed : bool; (* GraphSchemaBuilder::edge: true *)
  uniqueness : string; (* GraphSchemaBuilder::edge: FromLabelTo *)
}

type constraint_kind = Node_property_unique | Node_property_required | Edge_property_unique | Edge_property_required
type graph_constraint = { kind : constraint_kind; label : string; key : string }
type t = { nodes : node_type list; edges : edge_type list; constraints : graph_constraint list }

let required name = { name; ty = String_t; required = true }
let optional name = { name; ty = String_t; required = false }

let edge label ~from ~to_ fields = { label; from; to_; fields; directed = true; uniqueness = "FromLabelTo" }

let company : t =
  {
    nodes =
      [
        { label = "Agent"; fields = [ required "id" ] };
        { label = "Role"; fields = [ required "id" ] };
        {
          label = "Employee";
          fields = List.map required [ "id"; "name"; "title"; "department"; "level"; "compensation_band" ];
        };
      ];
    edges =
      [
        edge "HAS_ROLE" ~from:[ "Agent" ] ~to_:[ "Role" ] [];
        edge "REPORTS_TO" ~from:[ "Employee" ] ~to_:[ "Employee" ] [ optional "visibility"; optional "source" ];
      ];
    constraints = [];
  }

type schema = t

(* ---- serde JSON (struct fields in declaration order) ------------------ *)

open Typesec.Json

let strings l = Array (List.map (fun s -> String s) l)
let field_json (f : field) = Object [ ("name", String f.name); ("ty", String (match f.ty with String_t -> "String")); ("required", Bool f.required) ]

let constraint_name = function
  | Node_property_unique -> "NodePropertyUnique"
  | Node_property_required -> "NodePropertyRequired"
  | Edge_property_unique -> "EdgePropertyUnique"
  | Edge_property_required -> "EdgePropertyRequired"

let constraint_json c = Object [ (constraint_name c.kind, Object [ ("label", String c.label); ("key", String c.key) ]) ]

let to_json (s : schema) : Typesec.Json.t =
  Object
    [
      ("nodes", Array (List.map (fun (n : node_type) -> Object [ ("label", String n.label); ("fields", Array (List.map field_json n.fields)) ]) s.nodes));
      ( "edges",
        Array
          (List.map
             (fun (e : edge_type) ->
               Object
                 [
                   ("label", String e.label);
                   ("from", strings e.from);
                   ("to", strings e.to_);
                   ("fields", Array (List.map field_json e.fields));
                   ("directed", Bool e.directed);
                   ("uniqueness", String e.uniqueness);
                 ])
             s.edges) );
      ("constraints", Array (List.map constraint_json s.constraints));
    ]

let pretty (v : Typesec.Json.t) : string =
  let b = Buffer.create 1024 in
  write_pretty b 0 v;
  Buffer.contents b
