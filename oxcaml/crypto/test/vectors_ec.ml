(* RSA / ECDSA / JOSE known answers: RFC 7515 appendix A (HS256, RS256,
   ES256), RFC 8037 A.4 (EdDSA), RFC 6979 A.2.5/A.2.6 (P-256, P-384). *)

open Typesec_crypto
open Th

let b64 s = Result.get_ok (Base64.decode Base64.url_safe_no_pad s)

let params s =
  List.map (fun kv -> match String.index_opt kv '=' with
    | Some i -> (String.sub kv 0 i, String.sub kv (i + 1) (String.length kv - i - 1))
    | None -> failwith kv) (String.split_on_char ',' s)

let flip s i = String.mapi (fun j c -> if j = i then Char.chr (Char.code c lxor 1) else c) s

let jws () =
  List.iter
    (fun l ->
      match String.split_on_char ':' l with
      | [ alg; kv; token ] ->
          let kv = params kv in
          let input, sig_b64 =
            let i = String.rindex token '.' in
            (String.sub token 0 i, String.sub token (i + 1) (String.length token - i - 1))
          in
          let signature = b64 sig_b64 in
          let verify msg signature =
            match alg with
            | "HS256" ->
                (* jsonwebtoken compares the base64url strings of the MAC. *)
                Ct.equal (Base64.encode Base64.url_safe_no_pad (Hash.hmac Hash.SHA256 ~key:(b64 (List.assoc "k" kv)) msg))
                  (Base64.encode Base64.url_safe_no_pad signature)
            | "RS256" ->
                Rsa.verify ~padding:Rsa.Pkcs1_v1_5 ~hash:Hash.SHA256 ~n:(b64 (List.assoc "n" kv))
                  ~e:(b64 (List.assoc "e" kv)) ~msg ~signature
            | "ES256" ->
                Ecdsa.verify Ecdsa.P256 ~public_key:("\004" ^ b64 (List.assoc "x" kv) ^ b64 (List.assoc "y" kv)) ~msg ~signature
            | _ -> (
                match Ed25519.public_key_of_bytes (b64 (List.assoc "x" kv)) with
                | Ok pk -> Ed25519.verify pk ~msg ~signature
                | Error _ -> false)
          in
          check ("jws " ^ alg) (verify input signature);
          check ("jws " ^ alg ^ " tampered input") (not (verify (flip input 5) signature));
          check ("jws " ^ alg ^ " tampered sig") (not (verify input (flip signature 10)))
      | _ -> failwith l)
    (data_lines "jws_examples.txt")

let rfc6979 () =
  List.iter
    (fun l ->
      match String.split_on_char ':' l with
      | [ c; ux; uy; msg; r; s ] ->
          let curve = if c = "P256" then Ecdsa.P256 else Ecdsa.P384 in
          let public_key = "\004" ^ of_hex ux ^ of_hex uy and signature = of_hex r ^ of_hex s in
          let name = "rfc6979 " ^ c ^ " " ^ msg in
          check name (Ecdsa.verify curve ~public_key ~msg ~signature);
          check (name ^ " wrong msg") (not (Ecdsa.verify curve ~public_key ~msg:(msg ^ "!") ~signature));
          (* ECDSA has no low-S rule in ring: (r, n - s) also verifies. *)
          let len = Ecdsa.coordinate_size curve in
          let n = if c = "P256" then Z.of_string "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
            else Z.of_string "0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973" in
          let s' = Z.sub n (Z.of_string ("0x" ^ s)) in
          let s'_bytes = String.init len (fun i -> Char.chr (Z.to_int (Z.logand (Z.shift_right s' (8 * (len - 1 - i))) (Z.of_int 255)))) in
          check (name ^ " high-S accepted") (Ecdsa.verify curve ~public_key ~msg ~signature:(of_hex r ^ s'_bytes));
          check (name ^ " r = 0") (not (Ecdsa.verify curve ~public_key ~msg ~signature:(String.make len '\000' ^ of_hex s)));
          check (name ^ " compressed key rejected")
            (not (Ecdsa.verify curve ~public_key:("\002" ^ of_hex ux) ~msg ~signature))
      | _ -> failwith l)
    (data_lines "rfc6979.txt");
  check "P-256 base point on curve" (Ecdsa.on_curve_base Ecdsa.P256);
  check "P-384 base point on curve" (Ecdsa.on_curve_base Ecdsa.P384)

(* ring key-shape rules for RSA, exercised on the RFC 7515 A.2 key. *)
let rsa_rules () =
  match List.find_opt (fun l -> String.length l > 6 && String.sub l 0 6 = "RS256:") (data_lines "jws_examples.txt") with
  | None -> check "RS256 example present" false
  | Some l ->
      let kv, token = match String.split_on_char ':' l with [ _; kv; t ] -> (params kv, t) | _ -> assert false in
      let i = String.rindex token '.' in
      let msg = String.sub token 0 i and signature = b64 (String.sub token (i + 1) (String.length token - i - 1)) in
      let n = b64 (List.assoc "n" kv) and e = b64 (List.assoc "e" kv) in
      let v ?(padding = Rsa.Pkcs1_v1_5) ?(n = n) ?(e = e) ?(signature = signature) () =
        Rsa.verify ~padding ~hash:Hash.SHA256 ~n ~e ~msg ~signature
      in
      check "rs256 ok" (v ());
      check "n with leading zero rejected" (not (v ~n:("\000" ^ n) ()));
      check "e with leading zero rejected" (not (v ~e:("\000" ^ e) ()));
      check "e = 1 rejected" (not (v ~e:"\001" ()));
      check "signature longer than n rejected" (not (v ~signature:("\000" ^ signature) ()));
      check "PSS does not accept PKCS1 signature" (not (v ~padding:Rsa.Pss ()));
      check "zero signature rejected" (not (v ~signature:(String.make (String.length n) '\000') ()))

let run () =
  jws ();
  rfc6979 ();
  rsa_rules ()
