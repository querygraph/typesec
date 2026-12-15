(* grust-cypher's `CypherConstraintRegistry` (constraint part) and the
   `CypherSchemaApplication` that `apply_company_graph_cypher_constraints`
   returns. Named constraints are kept sorted by name (a BTreeMap); a batch
   is all-or-nothing. *)

module M = Map.Make (String)

type t = { named : Graph_schema.graph_constraint M.t; anonymous : Graph_schema.graph_constraint list }
type report = { created : int; skipped : int; dropped : int; missing : int }
type application = { schema : Graph_schema.t; report : report }

let of_schema (s : Graph_schema.t) = { named = M.empty; anonymous = s.constraints }
let zero = { created = 0; skipped = 0; dropped = 0; missing = 0 }
let add a b = { created = a.created + b.created; skipped = a.skipped + b.skipped; dropped = a.dropped + b.dropped; missing = a.missing + b.missing }

let apply_statement (r : t) : Cypher_ddl.statement -> (t * report, string) result = function
  | Create { name = None; constr; _ } -> Ok ({ r with anonymous = r.anonymous @ [ constr ] }, { zero with created = 1 })
  | Create { name = Some name; if_not_exists; constr } ->
      if M.mem name r.named then
        if if_not_exists then Ok (r, { zero with skipped = 1 })
        else Error (Printf.sprintf "Cypher execution error: constraint '%s' already exists" name)
      else Ok ({ r with named = M.add name constr r.named }, { zero with created = 1 })
  | Drop { name; if_exists } ->
      if M.mem name r.named then Ok ({ r with named = M.remove name r.named }, { zero with dropped = 1 })
      else if if_exists then Ok (r, { zero with missing = 1 })
      else Error (Printf.sprintf "Cypher execution error: constraint '%s' does not exist" name)

let constraints r = List.map snd (M.bindings r.named) @ r.anonymous

(* `apply_cypher_ddl_to_schema` without the backend write. *)
let apply (schema : Graph_schema.t) (r : t) (cypher : string) : (application * t, string) result =
  match Cypher_ddl.parse cypher with
  | Error e -> Error e
  | Ok stmts ->
      let rec go r acc = function
        | [] -> Ok ({ schema = { schema with constraints = constraints r }; report = acc }, r)
        | s :: rest -> ( match apply_statement r s with Error e -> Error e | Ok (r, rep) -> go r (add acc rep) rest)
      in
      go r zero stmts

let apply_company_graph_cypher_constraints () : (application, string) result =
  let schema = Graph_schema.company in
  Result.map fst (apply schema (of_schema schema) Cypher_ddl.company_graph_cypher_constraints)

let application_json (a : application) : Typesec.Json.t =
  let n k = Typesec.Json.int k in
  Typesec.Json.Object
    [
      ("schema", Graph_schema.to_json a.schema);
      ( "report",
        Typesec.Json.Object
          [ ("created", n a.report.created); ("skipped", n a.report.skipped); ("dropped", n a.report.dropped); ("missing", n a.report.missing) ] );
    ]
