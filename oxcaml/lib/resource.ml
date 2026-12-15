type 'r kind = { name : string; type_id : 'r Type.Id.t }

let new_kind name = { name; type_id = Type.Id.make () }
let kind_name k = k.name
let same_kind a b = Type.Id.provably_equal a.type_id b.type_id

type 'r t = { kind : 'r kind; id : string; tag : string option }

let make kind id = { kind; id; tag = None }
let id r = r.id
let kind r = r.kind
let resource_type r = r.kind.name

type generic

let generic_kind : generic kind = new_kind "GenericResource"
let generic ~id ~kind = { kind = generic_kind; id; tag = Some kind }
let to_string r = match r.tag with Some tag -> tag ^ ":" ^ r.id | None -> r.id
