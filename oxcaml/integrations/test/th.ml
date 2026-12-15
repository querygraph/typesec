(* Test helpers: failure counting (the style of oxcaml/test/unit.ml) and
   token minting for the JWT tests. *)

open Typesec_crypto

let failures = ref 0
let fail name msg = incr failures; Printf.printf "FAIL %s: %s\n%!" name msg
let check name c = if not c then fail name "condition false"
let eq name ~expected got = if got <> expected then fail name (Printf.sprintf "got %S expected %S" got expected)

let finish what =
  if !failures > 0 then (Printf.printf "%s: %d failure(s)\n" what !failures; exit 1)
  else Printf.printf "%s: ok\n" what

let b64 = Base64.encode Base64.url_safe_no_pad

let hash_of = function "HS384" -> Hash.SHA384 | "HS512" -> Hash.SHA512 | _ -> Hash.SHA256

(* [jsonwebtoken::encode] for HMAC, from raw header and claims JSON. *)
let hs_token ?(alg = "HS256") ~secret header claims =
  let msg = b64 header ^ "." ^ b64 claims in
  msg ^ "." ^ b64 (Hash.hmac (hash_of alg) ~key:secret msg)

let now () = Int64.to_int (Int64.of_float (Unix.gettimeofday ()))
