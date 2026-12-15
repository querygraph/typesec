(* JWT claim models and the verified-subject projection
   ([typesec_integrations::jwt::claims]), with [JwtClaims]'s serde_derive
   deserialization (what [jsonwebtoken::decode::<JwtClaims>] runs). *)

module D = Serde_de

(** Audience: some providers encode it as a string, others as a list. *)
type audience = Single of string | Multiple of string list

type t = {
  sub : string;
  iss : string;
  aud : audience;
  exp : int64;  (** [usize]: unsigned *)
  org_id : string option;
  organization_membership_id : string option;
  role : string option;
  permissions : string list;
}

let audience_contains aud needle =
  match aud with Single v -> v = needle | Multiple vs -> List.mem needle vs

let deserialize r : t =
  let sub = ref None and iss = ref None and aud = ref None and exp = ref None in
  let org_id = ref None and om = ref None and role = ref None and permissions = ref None in
  let field ?(seq_default = false) name set = { D.name; seq_default; set } in
  let audience r =
    match D.content r with
    | D.C_string s -> Single s
    | D.C_seq l when List.for_all (function D.C_string _ -> true | _ -> false) l ->
        Multiple (List.map (function D.C_string s -> s | _ -> assert false) l)
    | _ -> Serde_fmt.custom "data did not match any variant of untagged enum Audience"
  in
  let v =
    D.struct_visitor ~name:"JwtClaims"
      [ field "sub" (fun r -> sub := Some (D.string r));
        field "iss" (fun r -> iss := Some (D.string r));
        field "aud" (fun r -> aud := Some (audience r));
        field "exp" (fun r -> exp := Some (D.usize r));
        field ~seq_default:true "org_id" (fun r -> org_id := D.option D.string r);
        field ~seq_default:true "organization_membership_id" (fun r -> om := D.option D.string r);
        field ~seq_default:true "role" (fun r -> role := D.option D.string r);
        field ~seq_default:true "permissions" (fun r -> permissions := Some (D.vec D.string r)) ]
  in
  let req name cell = match !cell with Some v -> v | None -> Serde_fmt.missing_field name in
  (* Missing required fields are reported in declaration order. *)
  let check () = ignore (req "sub" sub); ignore (req "iss" iss); ignore (req "aud" aud); ignore (req "exp" exp) in
  D.deserialize_struct r { v with D.v_map = Option.map (fun f m -> f m; check ()) v.D.v_map };
  { sub = req "sub" sub; iss = req "iss" iss; aud = req "aud" aud; exp = req "exp" exp; org_id = !org_id;
    organization_membership_id = !om; role = !role; permissions = Option.value !permissions ~default:[] }

(** The verified identity extracted from an OIDC/JWT access token
    ([VerifiedSubject]). *)
module Verified = struct
  type nonrec t = {
    subject : string;
    org_id : string option;
    organization_membership_id : string option;
    roles : string list;  (** role names carried by the token *)
    permissions : string list;  (** permission names carried by the token *)
  }

  (** The best subject identifier for WorkOS FGA checks. *)
  let workos_membership_subject v = Option.value v.organization_membership_id ~default:v.subject
end

let verified_of_claims (c : t) : Verified.t =
  { subject = c.sub; org_id = c.org_id; organization_membership_id = c.organization_membership_id;
    roles = Option.to_list c.role; permissions = c.permissions }
