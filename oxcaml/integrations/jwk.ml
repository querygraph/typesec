(* jsonwebtoken 9.3.1 [jwk]: the [Jwk] / [JwkSet] model and its serde
   deserialization, from a [serde_json::Value] (the JWKS document) or from a
   token header's [jwk] member.

   A [Jwk] is two flattened halves: serde buffers every member, lets
   [CommonParameters] claim its fields (errors there are reported), then
   tries the untagged [AlgorithmParameters] variants on what is left (EC,
   RSA, oct, OKP, in that order; a variant that fails is skipped). *)

module D = Serde_de
module F = Serde_fmt

let key_algorithms =
  [ "HS256"; "HS384"; "HS512"; "ES256"; "ES384"; "RS256"; "RS384"; "RS512"; "PS256"; "PS384"; "PS512"; "EdDSA"; "RSA1_5";
    "RSA-OAEP"; "RSA-OAEP-256" ]

let curves = [ "P-256"; "P-384"; "P-521"; "Ed25519" ]

type common = {
  public_key_use : string option;  (** [use]: "sig", "enc" or other *)
  key_operations : string list option;  (** [key_ops] *)
  key_algorithm : string option;  (** [alg], one of [key_algorithms] *)
  key_id : string option;  (** [kid] *)
  x509_url : string option;
  x509_chain : string list option;
  x509_sha1_fingerprint : string option;
  x509_sha256_fingerprint : string option;
}

type params =
  | Elliptic_curve of { curve : string; x : string; y : string }
  | Rsa of { n : string; e : string }
  | Octet_key of { value : string }
  | Octet_key_pair of { curve : string; x : string }

type t = { common : common; algorithm : params }

let common_fields = [ "use"; "key_ops"; "alg"; "kid"; "x5u"; "x5c"; "x5t"; "x5t#S256" ]

(* [CommonParameters] through [FlatStructAccess]: claims its fields in entry
   order; returns the entries it left. *)
let common_of_entries entries =
  let use_ = ref None and ops = ref None and alg = ref None and kid = ref None in
  let x5u = ref None and x5c = ref None and x5t = ref None and x5t256 = ref None in
  let str = D.c_option (fun c -> D.c_string c) in
  D.c_struct ~known:common_fields entries (fun k v ->
      match k with
      | "use" -> use_ := str v
      | "key_ops" -> ops := D.c_option (D.c_seq (fun c -> D.c_string c)) v
      | "alg" -> alg := D.c_option (D.c_unit_enum ~variants:key_algorithms) v
      | "kid" -> kid := str v
      | "x5u" -> x5u := str v
      | "x5c" -> x5c := D.c_option (D.c_seq (fun c -> D.c_string c)) v
      | "x5t" -> x5t := str v
      | _ -> x5t256 := str v);
  ( { public_key_use = !use_; key_operations = !ops; key_algorithm = !alg; key_id = !kid; x509_url = !x5u;
      x509_chain = !x5c; x509_sha1_fingerprint = !x5t; x509_sha256_fingerprint = !x5t256 },
    List.filter (fun (k, _) -> not (List.mem k common_fields)) entries )

(* One untagged variant: a derived struct over the remaining entries. *)
let variant entries ~kty ~fields build =
  D.attempt (fun () ->
      let got = Hashtbl.create 4 in
      D.c_struct ~known:("kty" :: fields) entries (fun k v ->
          if k = "kty" then ignore (D.c_unit_enum ~by_ref:true ~variants:[ kty ] v)
          else if k = "crv" then Hashtbl.replace got k (D.c_unit_enum ~by_ref:true ~variants:curves v)
          else Hashtbl.replace got k (D.c_string v));
      if not (List.exists (fun (k, _) -> k = "kty") entries) then F.missing_field "kty";
      let field f = match Hashtbl.find_opt got f with Some v -> v | None -> F.missing_field f in
      build field)

let params_of_entries entries =
  let candidates =
    [ (fun () -> variant entries ~kty:"EC" ~fields:[ "crv"; "x"; "y" ] (fun f -> Elliptic_curve { curve = f "crv"; x = f "x"; y = f "y" }));
      (fun () -> variant entries ~kty:"RSA" ~fields:[ "n"; "e" ] (fun f -> Rsa { n = f "n"; e = f "e" }));
      (fun () -> variant entries ~kty:"oct" ~fields:[ "k" ] (fun f -> Octet_key { value = f "k" }));
      (fun () -> variant entries ~kty:"OKP" ~fields:[ "crv"; "x" ] (fun f -> Octet_key_pair { curve = f "crv"; x = f "x" })) ]
  in
  match List.find_map (fun c -> c ()) candidates with
  | Some p -> p
  | None -> F.custom "data did not match any variant of untagged enum AlgorithmParameters"

let of_entries entries =
  let common, rest = common_of_entries entries in
  { common; algorithm = params_of_entries rest }

(* [Jwk::deserialize] on a serde_json stream (a header's [jwk]). *)
let of_stream r =
  let rec collect m acc =
    match D.next_key m with Some k -> let v = D.next_value m D.content in collect m ((k, v) :: acc) | None -> List.rev acc
  in
  D.deserialize_map r { (D.visitor "struct Jwk") with v_map = Some (fun m -> of_entries (collect m [])) }

(* [serde_json::from_value::<JwkSet>]: errors have no position. *)
let set_of_json (v : Typesec.Json.t) : (t list, string) result =
  let jwk = function
    | D.C_map entries -> of_entries entries
    | c -> F.invalid_type (D.unexpected c) "struct Jwk"
  in
  let keys = function D.C_seq l -> List.map jwk l | c -> F.invalid_type (D.unexpected c) "a sequence" in
  try
    Ok
      (match D.content_of_json v with
       | D.C_map entries -> (
           match List.assoc_opt "keys" entries with Some k -> keys k | None -> F.missing_field "keys")
       | D.C_seq [] -> F.invalid_length 0 (F.struct_with "JwkSet" 1)
       | D.C_seq [ k ] -> keys k
       | D.C_seq l -> ignore (keys (List.hd l)); F.invalid_length (List.length l) "fewer elements in array"
       | c -> F.invalid_type (D.unexpected c) "struct JwkSet")
  with Serde_read.Error e -> Error (Serde_read.to_string e)

let find (keys : t list) kid = List.find_opt (fun k -> k.common.key_id = Some kid) keys
