(* The company-graph Cypher DDL of `typesec_rbac::graph_policy::schema`:
   the constraint script (byte-identical), and the registry application of
   `apply_company_graph_cypher_constraints` (grust-cypher's
   `apply_cypher_ddl_to_schema`) minus the final `store.apply_schema`, since
   the port has no graph store.

   Only the DDL that script needs is parsed: `CREATE CONSTRAINT [name]
   [IF NOT EXISTS] FOR|ON <pattern> REQUIRE|ASSERT v.key IS UNIQUE|IS NOT
   NULL` and `DROP CONSTRAINT name [IF EXISTS]`, following grust's parser.
   Index and graph-type DDL, and variables or keys that are not plain
   identifiers (grust also takes backquoted ones), are refused. *)

let company_graph_cypher_constraints =
  "\n\
   CREATE CONSTRAINT agent_id IF NOT EXISTS FOR (n:Agent) REQUIRE n.id IS UNIQUE;\n\
   CREATE CONSTRAINT role_id IF NOT EXISTS FOR (n:Role) REQUIRE n.id IS UNIQUE;\n\
   CREATE CONSTRAINT employee_id IF NOT EXISTS FOR (n:Employee) REQUIRE n.id IS UNIQUE;\n\
   CREATE CONSTRAINT employee_name_required IF NOT EXISTS FOR (n:Employee) REQUIRE n.name IS NOT NULL;\n"

type statement =
  | Create of { name : string option; if_not_exists : bool; constr : Graph_schema.graph_constraint }
  | Drop of { name : string; if_exists : bool }

exception Syntax of string

let fail fmt = Printf.ksprintf (fun s -> raise (Syntax s)) fmt
let is_space c = c = ' ' || c = '\t' || c = '\n' || c = '\r' || c = '\x0b' || c = '\x0c'
let trim = Typesec.Utf8.trim
let sub_from s i = String.sub s i (String.length s - i)

(* `scan_unquoted`: first offset outside '…' / "…" (backslash escapes) where
   [at] holds. *)
let scan_unquoted (s : string) (at : int -> bool) : int option =
  let n = String.length s in
  let rec go i quote escaped =
    if i >= n then None
    else
      let c = s.[i] in
      match quote with
      | Some q -> if escaped then go (i + 1) quote false else if c = '\\' then go (i + 1) quote true else go (i + 1) (if c = q then None else quote) false
      | None -> if c = '\'' || c = '"' then go (i + 1) (Some c) false else if at i then Some i else go (i + 1) None false
  in
  go 0 None false

let find_unquoted s ch = scan_unquoted s (fun i -> s.[i] = ch)

(* `find_unquoted_keyword`: case-insensitive, bounded by whitespace or ends. *)
let find_keyword s kw =
  let k = String.length kw and n = String.length s in
  scan_unquoted s (fun i ->
      i + k <= n
      && String.lowercase_ascii (String.sub s i k) = String.lowercase_ascii kw
      && (i = 0 || is_space s.[i - 1])
      && (i + k = n || is_space s.[i + k]))

let strip_leading_keyword s kw =
  let k = String.length kw in
  if String.length s > k && String.lowercase_ascii (String.sub s 0 k) = String.lowercase_ascii kw && is_space s.[k] then
    Some (trim (sub_from s k))
  else None

let is_identifier s =
  s <> ""
  && (match s.[0] with 'a' .. 'z' | 'A' .. 'Z' | '_' -> true | _ -> false)
  && String.for_all (function 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' -> true | _ -> false) s

let words s = List.filter (( <> ) "") (String.split_on_char ' ' (String.map (fun c -> if is_space c then ' ' else c) s))
let identifier what s = if is_identifier s then s else fail "%s must be a plain identifier in the OxCaml port: %s" what s

let var_label body =
  match String.index_opt body ':' with
  | None -> fail "constraint pattern requires variable:Label"
  | Some i ->
      let v = identifier "constraint pattern variable" (trim (String.sub body 0 i)) and label = trim (sub_from body (i + 1)) in
      if label = "" then fail "constraint pattern requires a label or type";
      (v, label)

let pattern p =
  let inside o c missing =
    let a = String.index p o in
    match String.index_from_opt p (a + 1) c with Some b -> String.sub p (a + 1) (b - a - 1) | None -> fail "%s" missing
  in
  if String.contains p '[' then (true, var_label (inside '[' ']' "constraint relationship pattern is missing ']'"))
  else if String.contains p '(' then (false, var_label (inside '(' ')' "constraint node pattern is missing ')'"))
  else fail "constraint pattern must be a node or relationship pattern"

let predicate pred var =
  match find_keyword pred "IS" with
  | None -> fail "constraint predicate requires 'IS UNIQUE' or 'IS NOT NULL'"
  | Some i -> (
      let target = trim (String.sub pred 0 i) in
      let v, key =
        match find_unquoted target '.' with
        | None -> fail "constraint predicate requires property syntax target.key"
        | Some d -> (identifier "constraint predicate" (String.sub target 0 d), identifier "property key" (sub_from target (d + 1)))
      in
      if v <> var then fail "constraint predicate variable '%s' does not match pattern variable '%s'" v var;
      let kind = trim (sub_from pred (i + 2)) in
      if String.lowercase_ascii kind = "unique" then (true, key)
      else if words kind = [ "NOT"; "NULL" ] then (false, key)
      else fail "unsupported constraint predicate; expected IS UNIQUE or IS NOT NULL, got: %s" kind)

let keyword_split s kws missing =
  match List.find_map (fun kw -> Option.map (fun i -> (i, String.length kw)) (find_keyword s kw)) kws with
  | Some (i, k) -> (String.sub s 0 i, sub_from s (i + k))
  | None -> fail "%s" missing

let create_constraint rest =
  let header, body = keyword_split rest [ "FOR"; "ON" ] "CREATE CONSTRAINT requires a FOR (or ON) pattern clause" in
  let header = trim header in
  let named h = if h = "" then None else if is_identifier h then Some h else fail "unsupported CREATE CONSTRAINT name: %s" h in
  let name, if_not_exists =
    match find_keyword header "IF" with
    | Some i ->
        let tail = trim (sub_from header (i + 2)) in
        if String.lowercase_ascii tail <> "not exists" && words tail <> [ "NOT"; "EXISTS" ] then
          fail "CREATE CONSTRAINT only supports the IF NOT EXISTS modifier";
        (named (trim (String.sub header 0 i)), true)
    | None -> (named header, false)
  in
  let pat, pred = keyword_split body [ "REQUIRE"; "ASSERT" ] "CREATE CONSTRAINT requires a REQUIRE (or ASSERT) predicate clause" in
  let is_edge, (var, label) = pattern (trim pat) in
  let unique, key = predicate (trim pred) var in
  let kind : Graph_schema.constraint_kind =
    match (is_edge, unique) with
    | false, true -> Node_property_unique
    | false, false -> Node_property_required
    | true, true -> Edge_property_unique
    | true, false -> Edge_property_required
  in
  Create { name; if_not_exists; constr = { kind; label; key } }

let drop_constraint rest =
  let name, if_exists =
    match find_keyword rest "IF" with
    | Some i ->
        if String.lowercase_ascii (trim (sub_from rest (i + 2))) <> "exists" then fail "DROP CONSTRAINT only supports the IF EXISTS modifier";
        (trim (String.sub rest 0 i), true)
    | None -> (trim rest, false)
  in
  if not (is_identifier name) then fail "DROP CONSTRAINT requires a constraint name";
  Drop { name; if_exists }

let statement s =
  let sub kw rest k = match strip_leading_keyword rest "CONSTRAINT" with Some r -> k (trim r) | None -> fail "%s DDL other than CONSTRAINT is not supported by the OxCaml port" kw in
  match strip_leading_keyword s "CREATE" with
  | Some rest -> sub "CREATE" rest create_constraint
  | None -> (
      match strip_leading_keyword s "DROP" with
      | Some rest -> sub "DROP" rest drop_constraint
      | None -> fail "unsupported Cypher DDL statement; expected CREATE/DROP CONSTRAINT, INDEX, or GRAPH TYPE: %s" s)

let parse (cypher : string) : (statement list, string) result =
  match Cypher_text.split_statements (Cypher_text.strip_comments cypher) with
  | [] -> Error "Cypher syntax error: Cypher DDL statement is empty"
  | stmts -> ( try Ok (List.map statement stmts) with Syntax m -> Error ("Cypher syntax error: " ^ m))
  | exception Cypher_text.Syntax m -> Error ("Cypher syntax error: " ^ m)
