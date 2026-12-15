(* A minimal in-memory stand-in for the parts of Grust (grust-core,
   grust-cypher) that the two company-graph examples use. The OxCaml port has
   no Grust: `oxcaml/codegen` (library `typesec_codegen`) ports only the
   typesec-facing pieces, i.e. the company `GraphSchema` value and the Cypher
   constraint DDL (CREATE/DROP CONSTRAINT). Everything below is example-local
   and covers exactly what the examples need:

   - `Graph`/`GraphBuilder` (grust-core): nodes kept in a map keyed by id
     (so `build` returns them sorted, like the BTreeMap), `Node::new` adds an
     `id` prop, re-adding a node with the same label merges props, edges are
     deduplicated by (from, label, to) (`EdgePolicy::DedupeByFromLabelTo`).
   - `GraphSchema::validate_graph` (grust-core), with grust's error texts.
     Values are strings only (`Value::String`); the company schema declares
     only `FieldType::String` fields.
   - `MemoryGraphStore` with `apply_schema` (constraints) and
     `put_typed_graph`.
   - One Cypher mutation shape, `MATCH (v:Label {key: 'x'}) SET v.k = 'y'
     RETURN v.a AS a, ...`; anything else is refused, never reinterpreted.
   - The Rust `{:?}` / `{:#?}` rendering of these values. *)

module S = Typesec_codegen.Graph_schema
module M = Map.Make (String)

type value = String of string
type props = value M.t (* a BTreeMap<String, Value> *)
type node = { id : string; label : string; props : props }
type edge = { from : string; to_ : string; e_label : string; e_props : props } (* id: None *)
type graph = { nodes : node list; edges : edge list }

let props_of_list l = List.fold_left (fun m (k, v) -> M.add k (String v) m) M.empty l

(* ---- GraphBuilder -------------------------------------------------------- *)

type builder = { mutable b_nodes : node M.t; mutable b_edges : edge list; keys : (string * string * string, unit) Hashtbl.t }

let builder () = { b_nodes = M.empty; b_edges = []; keys = Hashtbl.create 16 }

(* `builder.node(label, id).prop(..)...finish()`: returns the node id. *)
let add_node b ~label ~id (props : (string * string) list) =
  let props = props_of_list props in
  let props = if M.mem "id" props then props else M.add "id" (String id) props in
  let node = { id; label; props } in
  b.b_nodes <-
    M.update id
      (function
        | Some old when old.label = label -> Some { old with props = M.union (fun _ _ n -> Some n) old.props props }
        | _ -> Some node)
      b.b_nodes;
  id

(* `builder.edge(label, from, to).prop(..)...finish().written()`. *)
let add_edge b ~label ~from ~to_ (props : (string * string) list) =
  if Hashtbl.mem b.keys (from, label, to_) then false
  else (
    Hashtbl.replace b.keys (from, label, to_) ();
    b.b_edges <- { from; to_; e_label = label; e_props = props_of_list props } :: b.b_edges;
    true)

let build b = { nodes = List.map snd (M.bindings b.b_nodes); edges = List.rev b.b_edges }

(* The typed graph of a graph-policy document, as grust holds it. *)
let of_policy (g : Typesec.Graph_policy.t) =
  {
    nodes = List.map (fun (n : Typesec.Graph_policy.node) -> { id = n.id; label = n.label; props = props_of_list n.props }) g.nodes;
    edges = List.map (fun (e : Typesec.Graph_policy.edge) -> { from = e.from; to_ = e.to_; e_label = e.e_label; e_props = M.empty }) g.edges;
  }

(* ---- GraphSchema::validate_graph ---------------------------------------- *)

exception Schema of string

let fail fmt = Printf.ksprintf (fun s -> raise (Schema ("schema error: " ^ s))) fmt
let edge_key e = e.from ^ "\x1f" ^ e.e_label ^ "\x1f" ^ e.to_

let validate_props props (fields : S.field list) context =
  List.iter
    (fun (f : S.field) ->
      match M.find_opt f.name props, f.ty with
      | Some (String _), S.String_t -> ()
      | None, _ -> if f.required then fail "%s missing required field '%s'" context f.name)
    fields

let validate_node (s : S.t) n =
  match List.find_opt (fun (t : S.node_type) -> t.label = n.label) s.nodes with
  | None -> fail "schema has no node type '%s'" n.label
  | Some t ->
      validate_props n.props t.fields (Printf.sprintf "node '%s'" n.id);
      List.iter
        (fun (c : S.graph_constraint) ->
          if c.kind = S.Node_property_required && c.label = n.label && not (M.mem c.key n.props) then
            fail "node '%s' with label '%s' is missing required constrained property '%s'" n.id n.label c.key)
        s.constraints

let validate_edge (s : S.t) labels e =
  match List.find_opt (fun (t : S.edge_type) -> t.label = e.e_label) s.edges with
  | None -> fail "schema has no edge type '%s'" e.e_label
  | Some t ->
      let lookup id which =
        match List.assoc_opt id labels with Some l -> l | None -> fail "edge '%s' references unknown %s node '%s'" e.e_label which id
      in
      let fl = lookup e.from "from" and tl = lookup e.to_ "to" in
      let fm l = t.from = [] || List.mem l t.from and tm l = t.to_ = [] || List.mem l t.to_ in
      if not ((fm fl && tm tl) || ((not t.directed) && fm tl && tm fl)) then
        if not (fm fl) then fail "edge '%s' cannot start from node label '%s'" e.e_label fl
        else fail "edge '%s' cannot end at node label '%s'" e.e_label tl;
      validate_props e.e_props t.fields (Printf.sprintf "edge '%s'" e.e_label);
      List.iter
        (fun (c : S.graph_constraint) ->
          if c.kind = S.Edge_property_required && c.label = e.e_label && not (M.mem c.key e.e_props) then
            fail "edge '%s' from '%s' to '%s' is missing required constrained property '%s'" e.e_label e.from e.to_ c.key)
        s.constraints

let validate_uniqueness (s : S.t) g =
  let seen = Hashtbl.create 16 in
  List.iter
    (fun e ->
      match List.find_opt (fun (t : S.edge_type) -> t.label = e.e_label) s.edges with
      | Some t when t.uniqueness <> "None" ->
          let a, b = if t.directed || e.from <= e.to_ then (e.from, e.to_) else (e.to_, e.from) in
          if Hashtbl.mem seen (e.e_label, a, b) then
            fail "duplicate edge '%s' between '%s' and '%s' violates %s uniqueness" e.e_label a b t.uniqueness;
          Hashtbl.replace seen (e.e_label, a, b) ()
      | _ -> ())
    g.edges;
  List.iter
    (fun (c : S.graph_constraint) ->
      let seen = Hashtbl.create 16 in
      match c.kind with
      | S.Node_property_unique ->
          List.iter
            (fun n ->
              if n.label = c.label then
                match M.find_opt c.key n.props with
                | None -> ()
                | Some v -> (
                    match Hashtbl.find_opt seen v with
                    | Some first ->
                        fail "node '%s' with label '%s' duplicates unique constrained property '%s' from node '%s'" n.id c.label c.key first
                    | None -> Hashtbl.replace seen v n.id))
            g.nodes
      | S.Edge_property_unique ->
          List.iter
            (fun e ->
              if e.e_label = c.label then
                match M.find_opt c.key e.e_props with
                | None -> ()
                | Some v -> (
                    match Hashtbl.find_opt seen v with
                    | Some first -> fail "edge '%s' duplicates unique constrained property '%s' from edge '%s'" (edge_key e) c.key first
                    | None -> Hashtbl.replace seen v (edge_key e)))
            g.edges
      | S.Node_property_required | S.Edge_property_required -> ())
    s.constraints

let validate_graph (s : S.t) (g : graph) : (unit, string) result =
  try
    List.iter (validate_node s) g.nodes;
    let labels = List.map (fun n -> (n.id, n.label)) g.nodes in
    List.iter (validate_edge s labels) g.edges;
    validate_uniqueness s g;
    Ok ()
  with Schema e -> Error e

(* ---- MemoryGraphStore ---------------------------------------------------- *)

type store = { mutable constraints : S.graph_constraint list; mutable s_nodes : node M.t; mutable s_edges : edge list }

let memory_store () = { constraints = []; s_nodes = M.empty; s_edges = [] }

(* The store half of `apply_company_graph_cypher_constraints(&store)`: the
   DDL is parsed and applied by `Typesec_codegen`; the store keeps the result. *)
let apply_schema st (s : S.t) = st.constraints <- s.constraints

type load_report = { nodes : int; edges : int }

(* `put_typed_graph`: validate against the schema plus the store's own
   constraints, then upsert nodes and append edges. *)
let put_typed_graph st (s : S.t) (g : graph) : (load_report, string) result =
  match validate_graph { s with constraints = s.constraints @ st.constraints } g with
  | Error e -> Error e
  | Ok () ->
      List.iter (fun n -> st.s_nodes <- M.add n.id n st.s_nodes) g.nodes;
      st.s_edges <- st.s_edges @ g.edges;
      Ok { nodes = List.length g.nodes; edges = List.length g.edges }

(* ---- one Cypher mutation shape ------------------------------------------- *)

let ident = "([A-Za-z_][A-Za-z0-9_]*)"
let lit = "'([^'\\\\]*)'"

let mutation_re =
  Re.compile
    (Re.Perl.re
       (Printf.sprintf "^\\s*MATCH \\(%s:%s \\{%s: %s\\}\\) SET %s\\.%s = %s RETURN (.+?)\\s*$" ident ident ident lit ident ident lit))

let return_re = Re.compile (Re.Perl.re (Printf.sprintf "^\\s*%s\\.%s AS %s\\s*$" ident ident ident))

type table = { columns : string list; rows : value list list }

(* `execute_cypher_mutation_returning_with_options_on_store` for the one
   shape above: the matched node must exist, and the updated node must still
   satisfy the store's schema. *)
let execute_mutation st (s : S.t) (cypher : string) : (table, string) result =
  let unsupported () = Error ("Cypher shape not supported by the OxCaml example store: " ^ cypher) in
  match Re.exec_opt mutation_re cypher with
  | None -> unsupported ()
  | Some g -> (
      let get i = Re.Group.get g i in
      let var = get 1 and label = get 2 and key = get 3 and want = get 4 in
      let items = List.map (fun it -> Re.exec_opt return_re it) (String.split_on_char ',' (get 8)) in
      if get 5 <> var || List.exists (function None -> true | Some r -> Re.Group.get r 1 <> var) items then unsupported ()
      else
        let items = List.filter_map (Option.map (fun r -> (Re.Group.get r 2, Re.Group.get r 3))) items in
        let matched = M.filter (fun _ n -> n.label = label && M.find_opt key n.props = Some (String want)) st.s_nodes in
        let updated = M.map (fun n -> { n with props = M.add (get 6) (String (get 7)) n.props }) matched in
        let s = { s with constraints = s.constraints @ st.constraints } in
        match (try M.iter (fun _ n -> validate_node s n) updated; Ok () with Schema e -> Error e) with
        | Error e -> Error e
        | Ok () ->
            M.iter (fun id n -> st.s_nodes <- M.add id n st.s_nodes) updated;
            let row n = List.map (fun (k, _) -> Option.value (M.find_opt k n.props) ~default:(String "")) items in
            Ok { columns = List.map snd items; rows = List.map (fun (_, n) -> row n) (M.bindings updated) })

(* ---- Rust Debug rendering ------------------------------------------------ *)

type dbg = Struct of string * (string * dbg) list | Tuple of string * dbg list | Seq of dbg list | Map of (dbg * dbg) list | Str of string | Atom of string

let quote s =
  let b = Buffer.create (String.length s + 2) in
  Buffer.add_char b '"';
  String.iter (function '"' -> Buffer.add_string b "\\\"" | '\\' -> Buffer.add_string b "\\\\" | '\n' -> Buffer.add_string b "\\n" | c -> Buffer.add_char b c) s;
  Buffer.add_char b '"';
  Buffer.contents b

(* `{:?}` when [pretty] is false, `{:#?}` otherwise. *)
let rec render ~pretty ind d =
  let r = render ~pretty and pad n = String.make (4 * n) ' ' in
  let block o c items =
    if items = [] then o ^ c
    else if pretty then o ^ "\n" ^ String.concat "" (List.map (fun s -> pad (ind + 1) ^ s ^ ",\n") items) ^ pad ind ^ c
    else o ^ String.concat ", " items ^ c
  in
  match d with
  | Str s -> quote s
  | Atom s -> s
  | Tuple (n, xs) -> block (n ^ "(") ")" (List.map (r (ind + 1)) xs)
  | Seq xs -> block "[" "]" (List.map (r (ind + 1)) xs)
  | Map kvs -> block "{" "}" (List.map (fun (k, v) -> r (ind + 1) k ^ ": " ^ r (ind + 1) v) kvs)
  | Struct (n, fs) ->
      if pretty then block (n ^ " {") "}" (List.map (fun (k, v) -> k ^ ": " ^ r (ind + 1) v) fs)
      else n ^ " { " ^ String.concat ", " (List.map (fun (k, v) -> k ^ ": " ^ r ind v) fs) ^ " }"

let dbg_value (String s) = Tuple ("String", [ Str s ])
let dbg_props p = Map (List.map (fun (k, v) -> (Str k, dbg_value v)) (M.bindings p))

let dbg_graph (g : graph) =
  let node n = Struct ("Node", [ ("id", Tuple ("NodeId", [ Str n.id ])); ("label", Tuple ("Label", [ Str n.label ])); ("props", dbg_props n.props) ]) in
  let edge e =
    Struct
      ( "Edge",
        [
          ("id", Atom "None");
          ("from", Tuple ("NodeId", [ Str e.from ]));
          ("to", Tuple ("NodeId", [ Str e.to_ ]));
          ("label", Tuple ("Label", [ Str e.e_label ]));
          ("props", dbg_props e.e_props);
        ] )
  in
  Struct ("Graph", [ ("nodes", Seq (List.map node g.nodes)); ("edges", Seq (List.map edge g.edges)) ])

let debug d = render ~pretty:false 0 d
let debug_pretty d = render ~pretty:true 0 d
