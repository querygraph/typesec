(* jsonwebtoken 9.3.1 [Validation], [ClaimsForValidation] and [validate].

   The claims are read a second time into this lenient view: every field is
   a [TryParse] that swallows its own deserialization error, so a malformed
   [nbf] reads as "failed to parse" rather than failing the token (unless the
   reader is left mid-value, as serde_json leaves it). *)

module D = Serde_de
module R = Serde_read

type 'a try_parse = Parsed of 'a | Failed_to_parse | Not_present
type one_or_many = Single of string | Multiple of string list

type claims = {
  exp : int64 try_parse;  (** unsigned *)
  nbf : int64 try_parse;
  sub : string try_parse;
  iss : one_or_many try_parse;
  aud : one_or_many try_parse;
}

let two_pow_63 = 9.223372036854775808e18

(* [numeric_type]: any JSON value; u64 as is, finite non-negative floats
   rounded; everything else (including a syntax error) is [Failed_to_parse]. *)
let numeric r =
  try
    D.deserialize_any r
      { (D.visitor "A NumericType that can be reasonably coerced into a u64") with
        v_u64 = Some (fun x -> Parsed x);
        v_f64 =
          Some
            (fun f ->
              if Float.is_finite f && f >= 0.0 && f < 18446744073709551615.0 then
                let f = Float.round f in
                Parsed (if f >= two_pow_63 then Int64.add (Int64.of_float (f -. two_pow_63)) Int64.min_int else Int64.of_float f)
              else Serde_fmt.custom "NumericType must be representable as a u64") }
  with R.Error _ -> Failed_to_parse

(* [TryParse<T>]: [Option<T>::deserialize], errors swallowed. *)
let try_parse f r =
  try D.deserialize_option r ~none:(fun () -> Not_present) ~some:(fun r -> Parsed (f r)) with R.Error _ -> Failed_to_parse

(* The untagged [Issuer] / [Audience]: a string or a sequence of strings. *)
let one_or_many ~name r =
  match D.content r with
  | D.C_string s -> Single s
  | D.C_seq l when List.for_all (function D.C_string _ -> true | _ -> false) l ->
      Multiple (List.map (function D.C_string s -> s | _ -> assert false) l)
  | _ -> Serde_fmt.custom ("data did not match any variant of untagged enum " ^ name)

let deserialize r : claims =
  let exp = ref Not_present and nbf = ref Not_present and sub = ref Not_present in
  let iss = ref Not_present and aud = ref Not_present in
  let field name seq_default set = { D.name; seq_default; set } in
  D.deserialize_struct r
    (D.struct_visitor ~name:"ClaimsForValidation"
       [ field "exp" true (fun r -> exp := numeric r);
         field "nbf" true (fun r -> nbf := numeric r);
         field "sub" false (fun r -> sub := try_parse D.string r);
         field "iss" false (fun r -> iss := try_parse (one_or_many ~name:"Issuer") r);
         field "aud" false (fun r -> aud := try_parse (one_or_many ~name:"Audience") r) ]);
  { exp = !exp; nbf = !nbf; sub = !sub; iss = !iss; aud = !aud }

type t = {
  required_spec_claims : string list;
  leeway : int64;
  reject_tokens_expiring_in_less_than : int64;
  validate_exp : bool;
  validate_nbf : bool;
  validate_aud : bool;
  aud : string list option;
  iss : string list option;
  sub : string option;
  algorithms : Jws_header.alg list;
}

(* [Validation::default()] = [Validation::new(HS256)]. *)
let default =
  { required_spec_claims = [ "exp" ]; leeway = 60L; reject_tokens_expiring_in_less_than = 0L; validate_exp = true;
    validate_nbf = false; validate_aud = true; aud = None; iss = None; sub = None; algorithms = [ Jws_header.HS256 ] }

type failure = Missing_required_claim of string | Expired_signature | Immature_signature | Invalid_subject | Invalid_issuer | Invalid_audience

let intersects reference given = List.exists (fun g -> List.mem g reference) given
let ult a b = Int64.unsigned_compare a b < 0

(* [validate]; [now] is [get_current_timestamp()] (u64 seconds). Unsigned
   arithmetic wraps as in a release build. *)
let validate (c : claims) (o : t) ~(now : int64) : (unit, failure) result =
  let parsed = function Parsed _ -> true | _ -> false in
  let missing =
    List.find_opt
      (fun claim ->
        match claim with
        | "exp" -> not (parsed c.exp)
        | "sub" -> not (parsed c.sub)
        | "iss" -> not (parsed c.iss)
        | "aud" -> not (parsed c.aud)
        | "nbf" -> not (parsed c.nbf)
        | _ -> false)
      o.required_spec_claims
  in
  match missing with
  | Some claim -> Error (Missing_required_claim claim)
  | None -> (
      let expired =
        (o.validate_exp || o.validate_nbf)
        && match c.exp with
           | Parsed exp -> o.validate_exp && ult (Int64.sub exp o.reject_tokens_expiring_in_less_than) (Int64.sub now o.leeway)
           | _ -> false
      in
      let immature =
        (o.validate_exp || o.validate_nbf)
        && match c.nbf with Parsed nbf -> o.validate_nbf && ult (Int64.add now o.leeway) nbf | _ -> false
      in
      if expired then Error Expired_signature
      else if immature then Error Immature_signature
      else
        match (c.sub, o.sub) with
        | Parsed s, Some want when s <> want -> Error Invalid_subject
        | _ -> (
            let bad_iss =
              match (c.iss, o.iss) with
              | Parsed (Single s), Some ok -> not (List.mem s ok)
              | Parsed (Multiple l), Some ok -> not (intersects ok l)
              | _ -> false
            in
            if bad_iss then Error Invalid_issuer
            else if not o.validate_aud then Ok ()
            else
              match (c.aud, o.aud) with
              | Parsed _, None -> Error Invalid_audience
              | Parsed (Single s), Some ok when not (List.mem s ok) -> Error Invalid_audience
              | Parsed (Multiple l), Some ok when not (intersects ok l) -> Error Invalid_audience
              | _ -> Ok ()))
