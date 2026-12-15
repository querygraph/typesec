(* jsonwebtoken 9.3.1 [Algorithm] and [Header] with their serde
   deserialization ([Header::from_encoded]: base64url, then
   [serde_json::from_slice]). *)

module D = Serde_de

type alg = HS256 | HS384 | HS512 | ES256 | ES384 | RS256 | RS384 | RS512 | PS256 | PS384 | PS512 | EdDSA
type family = Hmac | Rsa | Ec | Ed

let all = [ HS256; HS384; HS512; ES256; ES384; RS256; RS384; RS512; PS256; PS384; PS512; EdDSA ]

let alg_to_string = function
  | HS256 -> "HS256" | HS384 -> "HS384" | HS512 -> "HS512" | ES256 -> "ES256" | ES384 -> "ES384"
  | RS256 -> "RS256" | RS384 -> "RS384" | RS512 -> "RS512" | PS256 -> "PS256" | PS384 -> "PS384"
  | PS512 -> "PS512" | EdDSA -> "EdDSA"

let names = List.map alg_to_string all
let alg_of_string s = List.find_opt (fun a -> alg_to_string a = s) all

let family = function
  | HS256 | HS384 | HS512 -> Hmac
  | RS256 | RS384 | RS512 | PS256 | PS384 | PS512 -> Rsa
  | ES256 | ES384 -> Ec
  | EdDSA -> Ed

type t = {
  typ : string option;
  alg : alg;
  cty : string option;
  jku : string option;
  jwk : Jwk.t option;
  kid : string option;
  x5u : string option;
  x5c : string list option;
  x5t : string option;
  x5t_s256 : string option;
}

let deserialize r : t =
  let typ = ref None and alg = ref None and cty = ref None and jku = ref None and jwk = ref None in
  let kid = ref None and x5u = ref None and x5c = ref None and x5t = ref None and x5t_s256 = ref None in
  let opt_s cell = fun r -> cell := D.option D.string r in
  let field name set = { D.name; seq_default = false; set } in
  let v =
    D.struct_visitor ~name:"Header"
      [ field "typ" (opt_s typ);
        field "alg" (fun r -> alg := Some (D.deserialize_unit_enum r ~variants:names));
        field "cty" (opt_s cty);
        field "jku" (opt_s jku);
        field "jwk" (fun r -> jwk := D.option Jwk.of_stream r);
        field "kid" (opt_s kid);
        field "x5u" (opt_s x5u);
        field "x5c" (fun r -> x5c := D.option (D.vec D.string) r);
        field "x5t" (opt_s x5t);
        field "x5t#S256" (opt_s x5t_s256) ]
  in
  let finish = { v with D.v_map = Option.map (fun f m -> f m; match !alg with None -> Serde_fmt.missing_field "alg" | Some _ -> ()) v.D.v_map } in
  D.deserialize_struct r finish;
  let alg = match !alg with Some a -> Option.get (alg_of_string a) | None -> assert false in
  { typ = !typ; alg; cty = !cty; jku = !jku; jwk = !jwk; kid = !kid; x5u = !x5u; x5c = !x5c; x5t = !x5t; x5t_s256 = !x5t_s256 }
