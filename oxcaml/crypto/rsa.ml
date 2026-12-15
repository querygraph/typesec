type padding = Pkcs1_v1_5 | Pss

let digest_info_prefix = function
  | Hash.SHA256 -> "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"
  | Hash.SHA384 -> "\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30"
  | Hash.SHA512 -> "\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"

(* ring [PublicModulus::from_be_bytes] / [PublicExponent::from_be_bytes]. *)
let parse_modulus n =
  let len = String.length n in
  if len = 0 || len > 1024 || n.[0] = '\000' then None
  else
    let z = Zbytes.of_be n in
    let bits = Z.numbits z in
    if (not (Z.testbit z 0)) || len * 8 < 2048 || bits > 8192 then None else Some (z, bits)

let parse_exponent e =
  let len = String.length e in
  if len = 0 || len > 5 || e.[0] = '\000' then None
  else
    let z = Zbytes.of_be e in
    if Z.lt z (Z.of_int 3) || Z.gt z (Z.of_int ((1 lsl 33) - 1)) || not (Z.testbit z 0) then None
    else Some z

let pkcs1_ok hash msg em k =
  let t = digest_info_prefix hash ^ Hash.digest hash msg in
  let ps = k - String.length t - 3 in
  ps >= 8 && String.equal em ("\x00\x01" ^ String.make ps '\xff' ^ "\x00" ^ t)

(* ring [PSS::verify] (EMSA-PSS-VERIFY with sLen = hLen). *)
let pss_ok hash msg em mod_bits =
  let em_bits = mod_bits - 1 in
  let em_len = (em_bits + 7) / 8 in
  let top_mask = 0xff lsr ((8 * em_len) - em_bits) in
  let h_len = Hash.digest_size hash in
  let db_len = em_len - 1 - h_len in
  let ps_len = db_len - h_len - 1 in
  let em =
    (* em is k bytes; when em_len = k - 1 the extra leading byte must be 0. *)
    if top_mask = 0xff then (if em.[0] <> '\000' then None else Some (String.sub em 1 em_len))
    else Some em
  in
  match em with
  | None -> false
  | Some em when db_len < 0 || ps_len < 0 || String.length em <> em_len -> false
  | Some em ->
      let masked_db = String.sub em 0 db_len in
      let h = String.sub em db_len h_len in
      em.[em_len - 1] = '\xbc'
      && Char.code masked_db.[0] land lnot top_mask land 0xff = 0
      &&
      let mask = Hash.mgf1 hash ~seed:h db_len in
      let db = Bytes.init db_len (fun i -> Char.chr (Char.code masked_db.[i] lxor Char.code mask.[i])) in
      Bytes.set db 0 (Char.chr (Char.code (Bytes.get db 0) land top_mask));
      let db = Bytes.to_string db in
      String.for_all (fun c -> c = '\000') (String.sub db 0 ps_len)
      && db.[ps_len] = '\001'
      &&
      let salt = String.sub db (db_len - h_len) h_len in
      let m_hash = Hash.digest hash msg in
      String.equal h (Hash.digest hash (String.make 8 '\000' ^ m_hash ^ salt))

let verify ~padding ~hash ~n ~e ~msg ~signature =
  match (parse_modulus n, parse_exponent e) with
  | Some (nz, bits), Some ez ->
      let k = String.length n in
      String.length signature = k
      &&
      let s = Zbytes.of_be signature in
      Z.sign s > 0 && Z.lt s nz
      &&
      let em = Zbytes.to_be (Z.powm s ez nz) k in
      (match padding with Pkcs1_v1_5 -> pkcs1_ok hash msg em k | Pss -> pss_ok hash msg em bits)
  | _ -> false
