(* Policy engine backed by verified JWT permission claims
   ([typesec_integrations::jwt::JwtClaimsEngine]): the fast first layer of a
   composed engine. Org-wide permissions in the token allow; anything else
   is delegated to a precise engine (RBAC, ODRL, WorkOS FGA, ...). *)

open Typesec

type t = { subject : string; permissions : (string, unit) Hashtbl.t; org_id : string option }

let make subject permissions org_id =
  let tbl = Hashtbl.create 16 in
  List.iter (fun p -> Hashtbl.replace tbl p ()) permissions;
  { subject; permissions = tbl; org_id }

(* [resource.split(['/', ':']).next()]: the text before the first separator. *)
let resource_type resource =
  let n = String.length resource in
  let rec go i = if i >= n || resource.[i] = '/' || resource.[i] = ':' then i else go (i + 1) in
  String.sub resource 0 (go 0)

let permission_matches t action resource =
  Hashtbl.mem t.permissions action || Hashtbl.mem t.permissions (resource_type resource ^ ":" ^ action)

let check t ~subject ~action ~resource : Policy.result =
  if subject <> t.subject then Policy.delegate "jwt" (Printf.sprintf "jwt claims are for '%s', not '%s'" t.subject subject)
  else if permission_matches t action resource then Policy.Allow
  else Policy.delegate "jwt" (Printf.sprintf "permission '%s' not present in jwt claims" action)

let engine_of t : Policy.engine = Policy.of_fun (fun ~subject ~action ~resource _ctx -> check t ~subject ~action ~resource)

(** [JwtClaimsEngine::new]: from a verified subject. *)
let create (v : Jwt_claims.Verified.t) = engine_of (make v.subject v.permissions v.org_id)

(** [JwtClaimsEngine::from_permissions]. *)
let from_permissions ~subject permissions = engine_of (make subject permissions None)
