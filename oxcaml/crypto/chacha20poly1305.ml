let key_size = 32
let nonce_size = 12
let tag_size = 16

let pad16 s = String.make ((16 - (String.length s mod 16)) mod 16) '\000'

let le64 n =
  let b = Bytes.create 8 in
  Bytes.set_int64_le b 0 (Int64.of_int n);
  Bytes.to_string b

let tag ~key ~nonce ~aad ciphertext =
  let otk = String.sub (Chacha20.block ~key ~nonce ~counter:0) 0 32 in
  Poly1305.mac ~key:otk
    (String.concat ""
       [ aad; pad16 aad; ciphertext; pad16 ciphertext;
         le64 (String.length aad); le64 (String.length ciphertext) ])

let encrypt ~key ~nonce ?(aad = "") plaintext =
  let ct = Chacha20.xor ~key ~nonce ~counter:1 plaintext in
  ct ^ tag ~key ~nonce ~aad ct

let decrypt ~key ~nonce ?(aad = "") input =
  let n = String.length input in
  if n < tag_size then None
  else
    let ct = String.sub input 0 (n - tag_size) in
    let t = String.sub input (n - tag_size) tag_size in
    if Ct.equal (tag ~key ~nonce ~aad ct) t then Some (Chacha20.xor ~key ~nonce ~counter:1 ct)
    else None
