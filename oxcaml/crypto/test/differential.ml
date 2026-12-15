(* Differential replay: every line of a corpus produced by the Rust crates
   typesec-integrations uses (ed25519-dalek 2.2.0, x25519-dalek 2.0.1,
   chacha20poly1305 0.10.1, sha2 0.10.9, base64 0.22.1, jsonwebtoken 9.3.1 on
   ring 0.17.14) must be reproduced exactly: same bytes, same accept/reject,
   same error strings. Default corpus: data/differential.jsonl; override with
   TYPESEC_CRYPTO_DIFF=/path/to/corpus.jsonl. *)

open Typesec_crypto
open Th

let str j k = Yojson.Safe.Util.(member k j |> to_string)
let hx j k = of_hex (str j k)
let cfg = function
  | "standard" -> Base64.standard | "standard_no_pad" -> Base64.standard_no_pad
  | "url_safe" -> Base64.url_safe | _ -> Base64.url_safe_no_pad

let ok_or_err = function Ok s -> `Assoc [ ("ok", `String (hex_of s)) ] | Error e -> `Assoc [ ("err", `String e) ]

let hash_of_alg a = match String.sub a 2 3 with "256" -> Hash.SHA256 | "384" -> Hash.SHA384 | _ -> Hash.SHA512
let b64u = Base64.decode Base64.url_safe_no_pad
let b64_err e = "Base64 error: " ^ Base64.error_to_string e

(* jsonwebtoken::crypto::verify after DecodingKey::from_{rsa,ec,ed}_components / from_secret. *)
let jwt_verify q : Yojson.Safe.t =
  let alg = str q "alg" and msg = hx q "msg" and sg = str q "sig" in
  let ( let* ) r f = match r with Ok v -> f v | Error e -> `Assoc [ ("err", `String (b64_err e)) ] in
  let with_sig f = let* s = b64u sg in `Bool (f s) in
  let key : (string * [ `Rsa of string * string | `Raw ], Base64.error) result =
    match str q "kty" with
    | "RSA" -> Result.bind (b64u (str q "n")) (fun n -> Result.map (fun e -> ("", `Rsa (n, e))) (b64u (str q "e")))
    | "EC" -> Result.bind (b64u (str q "x")) (fun x -> Result.map (fun y -> ("\004" ^ x ^ y, `Raw)) (b64u (str q "y")))
    | "OKP" -> Result.map (fun x -> (x, `Raw)) (b64u (str q "x"))
    | _ -> Ok (hx q "k", `Raw)
  in
  let* raw, kind = key in
  match (alg, kind) with
  | ("HS256" | "HS384" | "HS512"), _ ->
      `Bool (Ct.equal sg (Base64.encode Base64.url_safe_no_pad (Hash.hmac (hash_of_alg alg) ~key:raw msg)))
  | ("ES256" | "ES384"), _ ->
      with_sig (fun signature -> Ecdsa.verify (if alg = "ES256" then Ecdsa.P256 else Ecdsa.P384) ~public_key:raw ~msg ~signature)
  | "EdDSA", _ ->
      with_sig (fun signature ->
          match Ed25519.public_key_of_bytes raw with Ok pk -> Ed25519.verify pk ~msg ~signature | Error _ -> false)
  | _, `Rsa (n, e) ->
      with_sig (fun signature ->
          Rsa.verify ~padding:(if alg.[0] = 'P' then Rsa.Pss else Rsa.Pkcs1_v1_5) ~hash:(hash_of_alg alg) ~n ~e ~msg ~signature)
  | _, `Raw -> with_sig (fun _ -> false) (* ring cannot parse these bytes as an RSAPublicKey *)

let answer q : Yojson.Safe.t =
  let s x = `String (hex_of x) in
  match str q "op" with
  | "sha" ->
      let m = hx q "msg" in
      `Assoc [ ("sha256", s (Hash.sha256 m)); ("sha384", s (Hash.sha384 m)); ("sha512", s (Hash.sha512 m)) ]
  | "hmac" ->
      `String (Base64.encode Base64.url_safe_no_pad (Hash.hmac (hash_of_alg (str q "alg")) ~key:(hx q "key") (hx q "msg")))
  | "b64enc" ->
      let d = hx q "data" in
      `Assoc (List.map (fun c -> (c, `String (Base64.encode (cfg c) d))) [ "standard"; "standard_no_pad"; "url_safe"; "url_safe_no_pad" ])
  | "b64dec" -> ok_or_err (Result.map_error Base64.error_to_string (Base64.decode (cfg (str q "cfg")) (str q "s")))
  | "ed_pub" -> s (Ed25519.public_key_bytes (Option.get (Ed25519.secret_key_of_seed (hx q "seed"))))
  | "ed_sign" -> s (Ed25519.sign (Option.get (Ed25519.secret_key_of_seed (hx q "seed"))) (hx q "msg"))
  | "ed_verify" -> (
      match Ed25519.public_key_of_bytes (hx q "pk") with
      | Error e -> `Assoc [ ("key_err", `String e) ]
      | Ok pk -> `Bool (Ed25519.verify pk ~msg:(hx q "msg") ~signature:(hx q "sig")))
  | "x_pub" -> s (X25519.public_of_secret (Option.get (X25519.secret_of_bytes (hx q "sk"))))
  | "x_dh" -> s (Option.get (X25519.diffie_hellman (Option.get (X25519.secret_of_bytes (hx q "sk"))) (hx q "pk")))
  | "aead_enc" ->
      ok_or_err (Ok (Chacha20poly1305.encrypt ~key:(hx q "key") ~nonce:(hx q "nonce") ~aad:(hx q "aad") (hx q "input")))
  | "aead_dec" ->
      ok_or_err
        (Option.to_result ~none:"aead"
           (Chacha20poly1305.decrypt ~key:(hx q "key") ~nonce:(hx q "nonce") ~aad:(hx q "aad") (hx q "input")))
  | "jwt_verify" -> jwt_verify q
  | op -> failwith ("unknown op " ^ op)

let () =
  let path = Option.value (Sys.getenv_opt "TYPESEC_CRYPTO_DIFF") ~default:"data/differential.jsonl" in
  let by_op = Hashtbl.create 16 in
  In_channel.with_open_bin path (fun ic ->
      let rec loop n =
        match In_channel.input_line ic with
        | None -> ()
        | Some "" -> loop n
        | Some line ->
            let q = Yojson.Safe.from_string line in
            let op = str q "op" in
            Hashtbl.replace by_op op (1 + Option.value (Hashtbl.find_opt by_op op) ~default:0);
            let expected = Yojson.Safe.Util.member "out" q in
            let got = try answer q with e -> `String ("EXN " ^ Printexc.to_string e) in
            if not (Yojson.Safe.equal got expected) then
              check (Printf.sprintf "line %d %s: got %s expected %s" n op (Yojson.Safe.to_string got) (Yojson.Safe.to_string expected)) false
            else check "" true;
            loop (n + 1)
      in
      loop 1);
  Hashtbl.iter (fun op n -> Printf.printf "  %-11s %d\n" op n) by_op;
  finish ("crypto differential (" ^ path ^ ")")
