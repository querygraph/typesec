(* Known-answer tests from the official specifications, plus negative cases.
   EC/RSA/JOSE vectors live in Vectors_ec. *)

open Typesec_crypto
open Th

let fields l = String.split_on_char ':' l

(* ---- FIPS 180 SHA-2 ------------------------------------------------------ *)
let sha () =
  let msg = function
    | "empty" -> ""
    | "abc" -> "abc"
    | "m448" -> "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    | "m896" ->
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
    | _ -> String.make 1_000_000 'a'
  in
  List.iter
    (fun l ->
      match fields l with
      | [ alg; name; d ] ->
          let f = match alg with "256" -> Hash.sha256 | "384" -> Hash.sha384 | _ -> Hash.sha512 in
          eq_hex ("sha" ^ alg ^ " " ^ name) (f (msg name)) d
      | _ -> failwith l)
    (data_lines "fips180.txt");
  (* Incremental feeding must equal one-shot hashing at every split point. *)
  let m = String.init 300 (fun i -> Char.chr (i * 7 land 255)) in
  for cut = 0 to 300 do
    let c = Sha256.init () in
    Sha256.feed c (String.sub m 0 cut);
    Sha256.feed c (String.sub m cut (300 - cut));
    check (Printf.sprintf "sha256 split %d" cut) (Sha256.finish c = Sha256.digest m);
    let c = Sha512.init384 () in
    Sha512.feed c (String.sub m 0 cut);
    Sha512.feed c (String.sub m cut (300 - cut));
    check (Printf.sprintf "sha384 split %d" cut) (Sha512.finish c = Sha512.digest384 m)
  done;
  let c = Sha256.init () in
  ignore (Sha256.finish c);
  check "finished ctx rejects feed" (match Sha256.feed c "x" with () -> false | exception Invalid_argument _ -> true)

(* ---- RFC 4231 HMAC ---------------------------------------------------------- *)
let hmac () =
  List.iter
    (fun l ->
      match fields l with
      | [ n; trunc; key; data; h256; h384; h512 ] ->
          let cut s = if trunc = "128" then String.sub s 0 16 else s in
          let key = of_hex key and data = of_hex data in
          List.iter
            (fun (alg, name, exp) ->
              eq_hex ("hmac " ^ name ^ " case " ^ n) (cut (Hash.hmac alg ~key data)) exp;
              if trunc <> "128" then begin
                check ("hmac_verify " ^ name ^ " " ^ n) (Hash.hmac_verify alg ~key data ~tag:(of_hex exp));
                check ("hmac_verify tampered " ^ name ^ " " ^ n)
                  (not (Hash.hmac_verify alg ~key (data ^ "x") ~tag:(of_hex exp)))
              end)
            [ (Hash.SHA256, "sha256", h256); (Hash.SHA384, "sha384", h384); (Hash.SHA512, "sha512", h512) ]
      | _ -> failwith l)
    (data_lines "rfc4231.txt");
  check "ct equal" (Ct.equal "abc" "abc");
  check "ct differs" (not (Ct.equal "abc" "abd"));
  check "ct length" (not (Ct.equal "abc" "ab"))

(* ---- RFC 4648 base64 + strictness ----------------------------------------- *)
let base64 () =
  let pairs = [ ("", ""); ("f", "Zg=="); ("fo", "Zm8="); ("foo", "Zm9v"); ("foob", "Zm9vYg==");
                ("fooba", "Zm9vYmE="); ("foobar", "Zm9vYmFy") ] in
  List.iter
    (fun (raw, enc) ->
      let unpadded = String.concat "" (String.split_on_char '=' enc) in
      check ("b64 enc " ^ raw) (Base64.encode Base64.standard raw = enc);
      check ("b64 enc nopad " ^ raw) (Base64.encode Base64.url_safe_no_pad raw = unpadded);
      check ("b64 dec " ^ raw) (Base64.decode Base64.standard enc = Ok raw);
      check ("b64 dec nopad " ^ raw) (Base64.decode Base64.url_safe_no_pad unpadded = Ok raw);
      check ("b64 len " ^ raw) (Base64.encoded_len Base64.standard (String.length raw) = String.length enc);
      if enc <> unpadded then begin
        check ("padded rejected by no_pad " ^ raw) (Base64.decode Base64.url_safe_no_pad enc = Error Base64.Invalid_padding);
        check ("unpadded rejected by padded " ^ raw) (Base64.decode Base64.standard unpadded = Error Base64.Invalid_padding)
      end)
    pairs;
  let err cfg s = match Base64.decode cfg s with Ok _ -> "ok" | Error e -> Base64.error_to_string e in
  check "trailing bits" (err Base64.standard "Zh==" = "Invalid last symbol 104, offset 1.");
  check "lone symbol" (err Base64.url_safe_no_pad "Zm9vY" = "Invalid input length: 5");
  check "bad symbol" (err Base64.url_safe_no_pad "Zm9+" = "Invalid symbol 43, offset 3.");
  check "std rejects url" (err Base64.standard "Zm9_" = "Invalid symbol 95, offset 3.");
  check "whitespace" (err Base64.standard "Zm9v\n" = "Invalid symbol 10, offset 4.");
  check "pad in middle" (err Base64.standard "Zg==Zm9v" = "Invalid symbol 61, offset 2.");
  check "over-padding" (err Base64.standard "Zg===" = "Invalid symbol 61, offset 2.")

(* ---- RFC 8439 ChaCha20 / Poly1305 / AEAD ------------------------------------ *)
let chacha () =
  List.iteri
    (fun i l ->
      let name = Printf.sprintf "rfc8439 line %d" (i + 1) in
      match fields l with
      | [ "block"; k; n; c; out ] ->
          eq_hex name (Chacha20.block ~key:(of_hex k) ~nonce:(of_hex n) ~counter:(int_of_string c)) out
      | [ "enc"; k; n; c; pt; ct ] ->
          eq_hex name (Chacha20.xor ~key:(of_hex k) ~nonce:(of_hex n) ~counter:(int_of_string c) (of_hex pt)) ct
      | [ "poly"; k; m; tag ] -> eq_hex name (Poly1305.mac ~key:(of_hex k) (of_hex m)) tag
      | [ "keygen"; k; n; otk ] ->
          eq_hex name (String.sub (Chacha20.block ~key:(of_hex k) ~nonce:(of_hex n) ~counter:0) 0 32) otk
      | [ "aead"; k; n; aad; pt; ct; tag ] ->
          let key = of_hex k and nonce = of_hex n and aad = of_hex aad in
          let sealed = Chacha20poly1305.encrypt ~key ~nonce ~aad (of_hex pt) in
          eq_hex name sealed (ct ^ tag);
          check (name ^ " decrypt") (Chacha20poly1305.decrypt ~key ~nonce ~aad sealed = Some (of_hex pt));
          let tamper s i = String.mapi (fun j c -> if j = i then Char.chr (Char.code c lxor 1) else c) s in
          check (name ^ " tampered ct")
            (Chacha20poly1305.decrypt ~key ~nonce ~aad (tamper sealed 0) = None);
          check (name ^ " tampered tag")
            (Chacha20poly1305.decrypt ~key ~nonce ~aad (tamper sealed (String.length sealed - 1)) = None);
          check (name ^ " wrong aad") (Chacha20poly1305.decrypt ~key ~nonce ~aad:(aad ^ "x") sealed = None);
          check (name ^ " missing aad") (Chacha20poly1305.decrypt ~key ~nonce sealed = None);
          check (name ^ " wrong nonce") (Chacha20poly1305.decrypt ~key ~nonce:(tamper nonce 11) ~aad sealed = None);
          check (name ^ " truncated") (Chacha20poly1305.decrypt ~key ~nonce ~aad (String.sub sealed 0 15) = None)
      | _ -> failwith l)
    (data_lines "rfc8439.txt")

(* ---- RFC 7748 X25519 ------------------------------------------------------- *)
let x25519 () =
  let sm k u = X25519.scalar_mult ~scalar:(of_hex k) ~u:(of_hex u) in
  eq_hex "x25519 5.2 #1"
    (sm "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
       "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552";
  eq_hex "x25519 5.2 #2"
    (sm "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"
       "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")
    "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957";
  let k = ref (of_hex "0900000000000000000000000000000000000000000000000000000000000000") in
  let u = ref !k in
  let iterate n = for _ = 1 to n do let r = X25519.scalar_mult ~scalar:!k ~u:!u in u := !k; k := r done in
  iterate 1;
  eq_hex "x25519 1 iteration" !k "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079";
  iterate 999;
  eq_hex "x25519 1000 iterations" !k "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51";
  if Sys.getenv_opt "TYPESEC_CRYPTO_SLOW" = Some "1" then begin
    iterate 999_000;
    eq_hex "x25519 1000000 iterations" !k "7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424"
  end;
  let sec h = Option.get (X25519.secret_of_bytes (of_hex h)) in
  let a = sec "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a" in
  let b = sec "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb" in
  eq_hex "6.1 alice pub" (X25519.public_of_secret a) "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
  eq_hex "6.1 bob pub" (X25519.public_of_secret b) "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
  let shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742" in
  eq_hex "6.1 alice shared" (Option.get (X25519.diffie_hellman a (X25519.public_of_secret b))) shared;
  eq_hex "6.1 bob shared" (Option.get (X25519.diffie_hellman b (X25519.public_of_secret a))) shared;
  (* Low-order peer: dalek returns the all-zero secret, no error. *)
  let zero = Option.get (X25519.diffie_hellman a (String.make 32 '\000')) in
  check "low-order peer gives all-zero" (X25519.is_all_zero zero);
  check "short peer rejected" (X25519.diffie_hellman a "short" = None)

(* ---- RFC 8032 7.1 Ed25519 --------------------------------------------------- *)
let ed25519 () =
  let l = Z.(add (shift_left one 252) (of_string "27742317777372353535851937790883648493")) in
  List.iter
    (fun line ->
      match fields line with
      | [ name; sk; pk; msg; sigx ] ->
          let name = "rfc8032 TEST " ^ name in
          let key = Option.get (Ed25519.secret_key_of_seed (of_hex sk)) in
          eq_hex (name ^ " pk") (Ed25519.public_key_bytes key) pk;
          let msg = of_hex msg and sigb = of_hex sigx in
          eq_hex (name ^ " sig") (Ed25519.sign key msg) sigx;
          let vk = Result.get_ok (Ed25519.public_key_of_bytes (of_hex pk)) in
          check (name ^ " verify") (Ed25519.verify vk ~msg ~signature:sigb);
          let flip s i = String.mapi (fun j c -> if j = i then Char.chr (Char.code c lxor 4) else c) s in
          check (name ^ " tampered sig R") (not (Ed25519.verify vk ~msg ~signature:(flip sigb 3)));
          check (name ^ " tampered sig S") (not (Ed25519.verify vk ~msg ~signature:(flip sigb 40)));
          check (name ^ " tampered msg") (not (Ed25519.verify vk ~msg:(msg ^ "\000") ~signature:sigb));
          check (name ^ " short sig") (not (Ed25519.verify vk ~msg ~signature:(String.sub sigb 0 63)));
          (* Non-canonical S' = S + L is the same scalar but must be rejected. *)
          let s = Z.of_bits (String.sub sigb 32 32) in
          let s' = Z.add s l in
          if Z.numbits s' <= 256 then begin
            let b = Z.to_bits s' in
            let b = String.sub (b ^ String.make 32 '\000') 0 32 in
            check (name ^ " non-canonical S") (not (Ed25519.verify vk ~msg ~signature:(String.sub sigb 0 32 ^ b)))
          end
      | _ -> failwith line)
    (data_lines "rfc8032_7_1.txt");
  (* Key decoding mirrors dalek: an x-less y is rejected with dalek's message;
     a small-order key is accepted (non-strict verify). *)
  let bad = of_hex "0200000000000000000000000000000000000000000000000000000000000000" in
  check "undecompressable key" (Ed25519.public_key_of_bytes bad = Error "signature error: Cannot decompress Edwards point");
  let identity = of_hex "0100000000000000000000000000000000000000000000000000000000000000" in
  let vk = Result.get_ok (Ed25519.public_key_of_bytes identity) in
  check "small-order key + trivial signature verifies (dalek verify, not verify_strict)"
    (Ed25519.verify vk ~msg:"anything" ~signature:(identity ^ String.make 32 '\000'));
  let noncanon_r = of_hex "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" in
  check "non-canonical R rejected" (not (Ed25519.verify vk ~msg:"anything" ~signature:(noncanon_r ^ String.make 32 '\000')))

let random () =
  match (Random.bytes 32, Random.bytes 32, Random.bytes 0) with
  | Ok a, Ok b, Ok z ->
      check "random length" (String.length a = 32 && z = "");
      check "random fresh" (a <> b);
      check "random negative" (Result.is_error (Random.bytes (-1)));
      let k = Result.get_ok (Ed25519.generate ()) in
      let pk = Ed25519.public_key k in
      check "generated key signs" (Ed25519.verify pk ~msg:"m" ~signature:(Ed25519.sign k "m"));
      let x = Result.get_ok (X25519.generate ()) and y = Result.get_ok (X25519.generate ()) in
      check "generated x25519 agree"
        (X25519.diffie_hellman x (X25519.public_of_secret y) = X25519.diffie_hellman y (X25519.public_of_secret x))
  | _ -> check "random available" false

let () =
  random ();
  sha ();
  hmac ();
  base64 ();
  chacha ();
  x25519 ();
  ed25519 ();
  Vectors_ec.run ();
  finish "crypto vectors"
