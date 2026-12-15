(* Role-based access control (`typesec_rbac::{model, engine}`): roles grant
   permissions on resource globs, roles inherit from roles, assignments bind
   subjects (exact or glob) to roles. *)

type role = { name : string; permissions : string list; resources : string list; inherits : string list }
type assignment = { subject : string; roles : string list }
type policy = { roles : role list; assignments : assignment list }

(* ---- loading (serde shape of RbacPolicy) ------------------------------ *)

let decode (root : Yaml.node) : policy =
  let open Yaml_decode in
  let role ~path n =
    let fs = fields ~path ~what:"RoleDefinition" n in
    {
      name = required_string ~path n fs "name";
      permissions = string_list ~path fs "permissions";
      resources = string_list ~path fs "resources";
      inherits = string_list ~path fs "inherits";
    }
  in
  let assignment ~path n =
    let fs = fields ~path ~what:"Assignment" n in
    {
      subject = required_string ~path n fs "subject";
      roles = required_list ~path n fs "roles" (fun ~path n -> string_of ~path n);
    }
  in
  let fs = fields ~path:"" ~what:"RbacPolicy" root in
  { roles = required_list ~path:"" root fs "roles" role; assignments = default_list ~path:"" fs "assignments" assignment }

let policy_of_yaml (src : string) : (policy, string) result =
  match Yaml.parse src with
  | Error e -> Error e
  | Ok root -> ( try Ok (decode root) with Yaml_decode.Decode_error e -> Error e)

(* ---- inheritance ------------------------------------------------------- *)

let find_role p name = List.find_opt (fun (r : role) -> r.name = name) p.roles

(* `walk_inheritance`: depth-first, each role once, a role on the current
   path again is a cycle. *)
let walk_inheritance (start : string) (p : policy) (visit : role -> unit) : (unit, string) result =
  let visited = Hashtbl.create 16 and path = Hashtbl.create 16 in
  let exception Cycle of string in
  let rec go name =
    if Hashtbl.mem path name then raise (Cycle (Printf.sprintf "circular inheritance detected for role '%s'" name));
    if not (Hashtbl.mem visited name) then begin
      Hashtbl.replace visited name ();
      match find_role p name with
      | None -> ()
      | Some r ->
          Hashtbl.replace path name ();
          visit r;
          List.iter go r.inherits;
          Hashtbl.remove path name
    end
  in
  match go start with () -> Ok () | exception Cycle e -> Error e

let validate (p : policy) : (unit, string) result =
  let names = List.map (fun (r : role) -> r.name) p.roles in
  let unknown =
    List.find_map
      (fun (r : role) ->
        List.find_map
          (fun parent ->
            if List.mem parent names then None
            else Some (Printf.sprintf "role '%s' inherits from unknown role '%s'" r.name parent))
          r.inherits)
      p.roles
  in
  match unknown with
  | Some e -> Error e
  | None ->
      List.fold_left
        (fun acc (r : role) -> match acc with Error _ -> acc | Ok () -> walk_inheritance r.name p ignore)
        (Ok ()) p.roles

(* (permission, the granting role's own resources), own role first. *)
let flatten_role (name : string) (p : policy) : (string * string list) list =
  let grants = ref [] in
  ignore
    (walk_inheritance name p (fun r ->
         List.iter (fun perm -> grants := (perm, r.resources) :: !grants) r.permissions));
  List.rev !grants

(* ---- compiled engine --------------------------------------------------- *)

(* Grants keyed by permission, kept sorted (the Rust engine sorts them for
   its binary search; lookup is by equality either way). *)
type grants = (string * Glob.t list) list

let insert (g : grants) perm patterns : grants =
  if List.mem_assoc perm g then List.map (fun (p, ps) -> if p = perm then (p, ps @ patterns) else (p, ps)) g
  else g @ [ (perm, patterns) ]

let sort (g : grants) = List.stable_sort (fun (a, _) (b, _) -> String.compare a b) g

let allows (g : grants) action resource =
  match List.assoc_opt action g with
  | Some patterns -> List.exists (fun pat -> Glob.matches pat resource) patterns
  | None -> false

type t = { exact : (string, grants) Hashtbl.t; wildcard : (Glob.t * grants) list }

exception Load of string

let compile_glob p kind = match Glob.compile p ~kind with Ok g -> g | Error e -> raise (Load e)

let create (p : policy) : (t, string) result =
  match validate p with
  | Error e -> Error e
  | Ok () -> (
      let effective = Hashtbl.create 16 in
      List.iter (fun (r : role) -> Hashtbl.replace effective r.name (flatten_role r.name p)) p.roles;
      let exact = Hashtbl.create 16 and wildcard = ref [] in
      try
        List.iter
          (fun (a : assignment) ->
            let all =
              List.fold_left
                (fun acc role_name ->
                  match Hashtbl.find_opt effective role_name with
                  | None -> acc
                  | Some gs ->
                      List.fold_left
                        (fun acc (perm, pats) -> insert acc perm (List.map (fun x -> compile_glob x "resource") pats))
                        acc gs)
                [] (a : assignment).roles
              |> sort
            in
            if Glob.is_glob_pattern a.subject then
              wildcard := (compile_glob a.subject "subject", all) :: !wildcard
            else
              let cur = Option.value (Hashtbl.find_opt exact a.subject) ~default:[] in
              Hashtbl.replace exact a.subject
                (sort (List.fold_left (fun acc (perm, pats) -> insert acc perm pats) cur all)))
          p.assignments;
        Ok { exact; wildcard = List.rev !wildcard }
      with Load e -> Error e)

let of_yaml (src : string) : (t, string) result =
  match policy_of_yaml src with Error e -> Error ("YAML parse error: " ^ e) | Ok p -> create p

let check (t : t) ~subject ~action ~resource : Policy.result =
  let matched = ref false in
  let exact_allows =
    match Hashtbl.find_opt t.exact subject with
    | Some g ->
        matched := g <> [];
        allows g action resource
    | None -> false
  in
  if exact_allows then Policy.Allow
  else if
    List.exists
      (fun (pat, g) ->
        Glob.matches pat subject
        && begin
             if g <> [] then matched := true;
             allows g action resource
           end)
      t.wildcard
  then Policy.Allow
  else if not !matched then Policy.Deny (Printf.sprintf "no role assignments for subject '%s'" subject)
  else Policy.Deny (Printf.sprintf "no rule grants '%s' permission '%s' on '%s'" subject action resource)

let engine (t : t) : Policy.engine =
  { check_with_context = (fun ~subject ~action ~resource _ctx -> check t ~subject ~action ~resource) }
