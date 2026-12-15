(* Graph policies (`typesec_rbac::graph_policy`): rules over a typed company
   graph (Agent, Role, Employee nodes; HAS_ROLE, REPORTS_TO edges). Deny rules
   override; an allow needs a matching allow rule. The YAML is read as JSON
   first, so fields are strictly typed here (unlike RBAC/ODRL). *)

type scalar = S_bool of bool | S_int of string | S_float of float | S_string of string
type node = { id : string; label : string; props : (string * string) list (* all string-typed *) }
type edge = { e_label : string; from : string; to_ : string }

type target = { t_prefix : string; t_label : string option; t_eq : (string * scalar) list; t_ne : (string * scalar) list }

type relationship = {
  r_prefix : string; edge_label : string; from_label : string option; to_label : string option; no_cycle : bool;
  from_eq : (string * scalar) list; to_eq : (string * scalar) list;
  from_ne : (string * scalar) list; to_ne : (string * scalar) list;
}

type direction = Out | In | Both
type path = { p_from : string; p_to : string; p_edge : string; direction : direction }

type rule = {
  allow : bool; subject : string option; has_role : string option; action : string; resource : string;
  target : target option; relationship : relationship option; path_exists : path option;
}

type t = { nodes : node list; edges : edge list; rules : rule list }

exception Schema of string
exception Build_error of string

let fail fmt = Printf.ksprintf (fun s -> raise (Schema s)) fmt

(* ---- strict JSON decoding (serde_json::from_value) --------------------- *)

let kind = function
  | Json.Null -> "null" | Json.Bool b -> Printf.sprintf "boolean `%b`" b
  | Json.Number (Json.Int i) -> Printf.sprintf "integer `%s`" i
  | Json.Number (Json.Float f) -> Printf.sprintf "floating point `%s`" (Json.format_float f)
  | Json.String s -> "string " ^ Yaml_decode.debug_string s | Json.Array _ -> "sequence" | Json.Object _ -> "map"

let obj ~what = function Json.Object fs -> fs | v -> fail "invalid type: %s, expected struct %s" (kind v) what
let str = function Json.String s -> s | v -> fail "invalid type: %s, expected a string" (kind v)
let req fs k = match List.assoc_opt k fs with Some v -> v | None -> fail "missing field `%s`" k
let opt fs k f = match List.assoc_opt k fs with None | Some Json.Null -> None | Some v -> Some (f v)
let list fs k f = match List.assoc_opt k fs with None -> [] | Some (Json.Array xs) -> List.map f xs | Some v -> fail "invalid type: %s, expected a sequence" (kind v)

let scalar = function
  | Json.Bool b -> S_bool b
  | Json.Number (Json.Int i) when (match Int64.of_string_opt i with Some _ -> true | None -> false) -> S_int i
  | Json.Number (Json.Int i) -> S_float (float_of_string i)
  | Json.Number (Json.Float f) -> S_float f
  | Json.String s -> S_string s
  | _ -> fail "data did not match any variant of untagged enum Scalar"

let scalar_map fs k =
  match List.assoc_opt k fs with
  | None -> []
  | Some (Json.Object kv) -> List.map (fun (k, v) -> (k, scalar v)) kv
  | Some v -> fail "invalid type: %s, expected a map" (kind v)

let decode_rule v =
  let fs = obj ~what:"GraphRule" v in
  let allow =
    match opt fs "effect" str with
    | None | Some "allow" -> true
    | Some "deny" -> false
    | Some other -> fail "unknown variant `%s`, expected `allow` or `deny`" other
  in
  let where = match List.assoc_opt "where" fs with None -> [] | Some w -> obj ~what:"GraphConditions" w in
  let target =
    opt where "target" (fun v ->
        let fs = obj ~what:"TargetCondition" v in
        { t_prefix = str (req fs "resource_prefix"); t_label = opt fs "label" str;
          t_eq = scalar_map fs "property_equals"; t_ne = scalar_map fs "property_not_equals" })
  in
  let relationship =
    opt where "relationship" (fun v ->
        let fs = obj ~what:"RelationshipCondition" v in
        { r_prefix = str (req fs "resource_prefix"); edge_label = str (req fs "edge_label");
          from_label = opt fs "from_label" str; to_label = opt fs "to_label" str;
          no_cycle = (match List.assoc_opt "no_cycle" fs with
                      | None -> false | Some (Json.Bool b) -> b
                      | Some v -> fail "invalid type: %s, expected a boolean" (kind v));
          from_eq = scalar_map fs "from_property_equals"; to_eq = scalar_map fs "to_property_equals";
          from_ne = scalar_map fs "from_property_not_equals"; to_ne = scalar_map fs "to_property_not_equals" })
  in
  let path_exists =
    opt where "path_exists" (fun v ->
        let fs = obj ~what:"PathCondition" v in
        let direction =
          match opt fs "direction" str with
          | None | Some "out" -> Out | Some "in" -> In | Some "both" -> Both
          | Some other -> fail "unknown variant `%s`, expected one of `out`, `in`, `both`" other
        in
        { p_from = str (req fs "from"); p_to = str (req fs "to"); p_edge = str (req fs "edge"); direction })
  in
  { allow; subject = opt fs "subject" str; has_role = opt fs "subject_has_role" str;
    action = str (req fs "action"); resource = str (req fs "resource"); target; relationship; path_exists }

(* ---- typed graph build (typed_graph.rs) -------------------------------- *)

let employee_fields = [ "id"; "name"; "title"; "department"; "level"; "compensation_band" ]

let build_node labels v =
  let fs = obj ~what:"AuthoredNode" v in
  let id = str (req fs "id") and label = str (req fs "label") in
  let props = match List.assoc_opt "props" fs with None -> [] | Some p -> obj ~what:"a map" p in
  if Hashtbl.mem labels id then raise (Build_error (Printf.sprintf "duplicate graph node '%s'" id));
  Hashtbl.replace labels id label;
  if List.mem_assoc "id" props then
    raise (Build_error (Printf.sprintf "node '%s' must use top-level id, not props.id" id));
  let flat = ("id", Json.String id) :: props in
  let allowed = match label with
    | "Agent" | "Role" -> [ "id" ] | "Employee" -> employee_fields
    | other -> raise (Build_error (Printf.sprintf "unknown graph node label '%s'" other)) in
  (* zod-rs lists every issue: declared fields in order, then unknown keys *)
  let received = function
    | Json.Null -> "null" | Json.Bool _ -> "bool" | Json.Number _ -> "number"
    | Json.String _ -> "string" | Json.Array _ -> "array" | Json.Object _ -> "object"
  in
  let issues =
    List.filter_map
      (fun k ->
        match List.assoc_opt k flat with
        | Some (Json.String "") -> Some (k ^ ": Too small: expected string to have >= 1 characters")
        | Some (Json.String _) -> None
        | Some other -> Some (Printf.sprintf "%s: Invalid input: expected string, received %s" k (received other))
        | None -> Some (k ^ ": Value is required but was not provided"))
      allowed
    @ List.filter_map (fun (k, _) -> if List.mem k allowed then None else Some ("Unrecognized key: " ^ k)) flat
  in
  if issues <> [] then
    raise
      (Build_error
         (Printf.sprintf "%s node '%s' validation failed: schema error: zod-rs validation failed: %s" label id
            (String.concat "" (List.map (fun i -> "\n  - " ^ i) issues))));
  let props = List.map (fun k -> match List.assoc_opt k flat with Some (Json.String s) -> (k, s) | _ -> (k, "")) allowed in
  { id; label; props }

let build_edge labels v =
  let fs = obj ~what:"AuthoredEdge" v in
  let e_label = str (req fs "label") and from = str (req fs "from") and to_ = str (req fs "to") in
  (match List.assoc_opt "props" fs with
   | None | Some (Json.Object []) -> ()
   | Some (Json.Object _) ->
       raise (Build_error (Printf.sprintf "edge '%s' from '%s' to '%s' does not allow props" e_label from to_))
   | Some v -> ignore (obj ~what:"a map" v));
  let endpoint id expected which =
    match Hashtbl.find_opt labels id with
    | None -> raise (Build_error (Printf.sprintf "%s edge references unknown %s node '%s'" e_label which id))
    | Some actual when actual <> expected ->
        raise (Build_error (Printf.sprintf "%s edge %s node '%s' must have label '%s', found '%s'" e_label which id expected actual))
    | Some _ -> ()
  in
  (match e_label with
   | "HAS_ROLE" -> endpoint from "Agent" "from"; endpoint to_ "Role" "to"
   | "REPORTS_TO" -> endpoint from "Employee" "from"; endpoint to_ "Employee" "to"
   | other -> raise (Build_error (Printf.sprintf "unknown graph edge label '%s'" other)));
  if from = "" || to_ = "" then
    raise (Build_error (Printf.sprintf "%s edge '%s' -> '%s' validation failed: string must contain at least 1 character" e_label from to_));
  { e_label; from; to_ }

(* `GraphPolicyDocument::from_json_value`: decode an already-parsed document
   and build the typed graph. *)
let document_of_json_value (json : Json.t) : (t, string) result =
  try
    let top = obj ~what:"RawGraphPolicyDocument" json in
    let gp = obj ~what:"RawGraphPolicy" (req top "graph_policy") in
    let graph = obj ~what:"AuthoredGraph" (req gp "graph") in
    let raw_nodes = list graph "nodes" Fun.id and raw_edges = list graph "edges" Fun.id in
    let rules = list gp "rules" decode_rule in
    (* schema errors surface before graph build errors, as serde runs first *)
    List.iter (fun v -> let fs = obj ~what:"AuthoredNode" v in ignore (str (req fs "id")); ignore (str (req fs "label"))) raw_nodes;
    List.iter (fun v -> let fs = obj ~what:"AuthoredEdge" v in ignore (str (req fs "label")); ignore (str (req fs "from")); ignore (str (req fs "to"))) raw_edges;
    let labels = Hashtbl.create 16 in
    match
      let nodes = List.map (build_node labels) raw_nodes in
      let edges = List.map (build_edge labels) raw_edges in
      { nodes; edges; rules }
    with
    | t -> Ok t
    | exception Build_error e -> Error e
  with Schema e -> Error ("Graph policy schema error: " ^ e)

(* `GraphPolicyDocument::from_json`. *)
let document_of_json (src : string) : (t, string) result =
  match Json.parse src with
  | Error e -> Error ("JSON parse error: " ^ e)
  | Ok json -> document_of_json_value json

(* `GraphPolicyDocument::from_yaml`: parse and build the typed graph. *)
let document_of_yaml (src : string) : (t, string) result =
  match Yaml.parse src with
  | Error e -> Error ("YAML parse error: " ^ e)
  | Ok root -> document_of_json_value (Yaml_decode.to_json root)

(* `GraphPolicyDocument::validate`. *)
let validate (t : t) : (unit, string) result =
      if t.rules = [] then Error "graph policy must contain at least one rule"
      else (
        match List.find_map (fun r -> match Glob.compile r.resource ~kind:"resource" with Error e -> Some e | Ok _ -> None) t.rules with
        | Some e -> Error e
        | None -> Ok ())

(* `GraphPolicyEngine::from_yaml`. *)
let of_yaml (src : string) : (t, string) result =
  match document_of_yaml src with
  | Error e -> Error ("Graph policy YAML parse error: " ^ e)
  | Ok t -> Result.map (fun () -> t) (validate t)

(* ---- evaluation (eval.rs) ---------------------------------------------- *)

let node_by_id g id = List.find_opt (fun n -> n.id = id) g.nodes

let scalar_eq (props : (string * string) list) k = function
  | S_string s -> List.assoc_opt k props = Some s
  | _ -> false (* typed props are strings; another scalar type never equals *)

let node_matches n label eq ne =
  (match label with Some l -> n.label = l | None -> true)
  && List.for_all (fun (k, v) -> scalar_eq n.props k v) eq
  && List.for_all (fun (k, v) -> not (scalar_eq n.props k v)) ne

let neighbors g node lbl dir =
  List.concat_map
    (fun e ->
      if e.e_label <> lbl then []
      else
        match dir with
        | Out -> if e.from = node then [ e.to_ ] else []
        | In -> if e.to_ = node then [ e.from ] else []
        | Both -> if e.from = node then [ e.to_ ] else if e.to_ = node then [ e.from ] else [])
    g.edges

let path_exists g from to_ lbl dir =
  if from = to_ then true
  else begin
    let seen = Hashtbl.create 16 and queue = Queue.create () in
    Hashtbl.replace seen from ();
    Queue.push from queue;
    let found = ref false in
    while (not !found) && not (Queue.is_empty queue) do
      let cur = Queue.pop queue in
      List.iter
        (fun nx ->
          if nx = to_ then found := true
          else if not (Hashtbl.mem seen nx) then (Hashtbl.replace seen nx (); Queue.push nx queue))
        (neighbors g cur lbl dir)
    done;
    !found
  end

let expand v subject = if v = "$subject" then subject else v

let rule_matches g r ~subject ~action ~resource =
  r.action = action
  && (match Glob.compile r.resource ~kind:"resource" with Ok p -> Glob.matches p resource | Error _ -> false)
  && (match r.subject with Some s -> s = subject | None -> true)
  && (match r.has_role with
      | Some role -> List.exists (fun e -> e.from = subject && e.to_ = role && e.e_label = "HAS_ROLE") g.edges
      | None -> true)
  && (match r.target with
      | None -> true
      | Some c -> (
          match Utf8.strip_prefix ~prefix:c.t_prefix resource with
          | None -> false
          | Some id -> ( match node_by_id g id with Some n -> node_matches n c.t_label c.t_eq c.t_ne | None -> false)))
  && (match r.relationship with
      | None -> true
      | Some c -> (
          match Option.bind (Utf8.strip_prefix ~prefix:c.r_prefix resource) (Utf8.split_once ~sep:"/") with
          | None -> false
          | Some (f, t) -> (
              match (node_by_id g f, node_by_id g t) with
              | Some fnode, Some tnode ->
                  node_matches fnode c.from_label c.from_eq c.from_ne
                  && node_matches tnode c.to_label c.to_eq c.to_ne
                  && not (c.no_cycle && path_exists g t f c.edge_label Out)
              | _ -> false)))
  &&
  match r.path_exists with
  | None -> true
  | Some c ->
      let from = expand c.p_from subject and to_ = expand c.p_to subject in
      (* an allow rule's reflexive path must be grounded in a real node *)
      if r.allow && from = to_ && node_by_id g from = None then false
      else path_exists g from to_ c.p_edge c.direction

let check (g : t) ~subject ~action ~resource : Policy.result =
  let rec go allowed = function
    | [] ->
        if allowed then Policy.Allow
        else Policy.Deny (Printf.sprintf "no graph rule grants '%s' permission '%s' on '%s'" subject action resource)
    | r :: rest ->
        if not (rule_matches g r ~subject ~action ~resource) then go allowed rest
        else if not r.allow then
          Policy.Deny (Printf.sprintf "graph policy deny rule matched '%s' on '%s'" action resource)
        else go true rest
  in
  go false g.rules

let engine (g : t) : Policy.engine =
  { check_with_context = (fun ~subject ~action ~resource _ -> check g ~subject ~action ~resource) }

let counts g = (List.length g.nodes, List.length g.edges, List.length g.rules)
