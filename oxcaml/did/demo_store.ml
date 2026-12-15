type key_pair = { public : string; private_ : string }

(* Non-cryptographic FNV/xorshift expansion (u64 wrapping arithmetic). *)
let derive_bytes domain seed len =
  let state = ref 0xcbf29ce484222325L in
  String.iter
    (fun c ->
      state := Int64.logxor !state (Int64.of_int (Char.code c));
      state := Int64.mul !state 0x100000001b3L)
    (domain ^ seed);
  let out = Buffer.create (len + 8) in
  while Buffer.length out < len do
    let s = !state in
    let s = Int64.logxor s (Int64.shift_right_logical s 12) in
    let s = Int64.logxor s (Int64.shift_left s 25) in
    let s = Int64.logxor s (Int64.shift_right_logical s 27) in
    let s = Int64.mul s 0x2545f4914f6cdd1dL in
    state := s;
    let b = Bytes.create 8 in
    Bytes.set_int64_le b 0 s;
    Buffer.add_bytes out b
  done;
  Buffer.sub out 0 len

let from_seed seed =
  let p = derive_bytes "typesec-did-private" seed 32 in
  { public = p; private_ = p }

let public_key k = k.public

let derive_shared_key private_key public_key nonce aad =
  let pair = if String.compare private_key public_key <= 0 then private_key ^ public_key else public_key ^ private_key in
  derive_bytes "typesec-did-shared" (pair ^ nonce ^ aad) 32

let xor_stream input key =
  String.mapi (fun i c -> Char.chr (Char.code c lxor Char.code key.[i mod String.length key])) input

let as_key_store pairs =
  let tbl = Hashtbl.create 8 in
  List.iter (fun (d, k) -> Hashtbl.replace tbl (Did.as_str d) k) pairs;
  let key did =
    match Hashtbl.find_opt tbl (Did.as_str did) with
    | Some k -> Ok k
    | None -> Error (Did_error.Missing_private_key (Did.as_str did))
  in
  let ( let* ) = Result.bind in
  {
    Keystore.sign =
      (fun signer message ->
        let* k = key signer in
        Ok (Crypto.hex_encode (derive_bytes k.private_ message 32)));
    verify =
      (fun m message signature ->
        let* public = Document.public_key m in
        let expected = Crypto.hex_encode (derive_bytes public message 32) in
        if Typesec_crypto.Ct.equal expected signature then Ok () else Error Did_error.Invalid_signature);
    encrypt_for =
      (fun ~sender ~recipient_public ~plaintext ~nonce ~aad ->
        let* k = key sender in
        Ok (Crypto.hex_encode (xor_stream plaintext (derive_shared_key k.private_ recipient_public nonce aad))));
    decrypt_for =
      (fun ~recipient ~sender_public ~nonce ~ciphertext_hex ~aad ->
        let* k = key recipient in
        let* ciphertext = Crypto.hex_decode ciphertext_hex in
        Ok (xor_stream ciphertext (derive_shared_key k.private_ sender_public nonce aad)));
  }
