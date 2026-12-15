module Sha256 = Typesec_crypto.Sha256

let unix_time () = Int64.of_float (Float.of_int (truncate (Unix.time ())))

let sha256_tagged domain data =
  let ctx = Sha256.init () in
  Sha256.feed ctx domain;
  Sha256.feed ctx "\000";
  Sha256.feed ctx data;
  Sha256.finish ctx

let random_nonce () = Result.map_error (fun e -> Did_error.Key_gen e) (Typesec_crypto.Random.bytes 12)
let hex = "0123456789abcdef"

let hex_encode s =
  let b = Buffer.create (2 * String.length s) in
  String.iter
    (fun c ->
      Buffer.add_char b hex.[Char.code c lsr 4];
      Buffer.add_char b hex.[Char.code c land 15])
    s;
  Buffer.contents b

let hex_value = function
  | '0' .. '9' as c -> Char.code c - 48
  | 'a' .. 'f' as c -> Char.code c - 87
  | 'A' .. 'F' as c -> Char.code c - 55
  | _ -> 0xff

let hex_decode s =
  let n = String.length s in
  if n mod 2 <> 0 then Error Did_error.Invalid_hex
  else
    let out = Bytes.create (n / 2) in
    let rec go i =
      if i >= n / 2 then Ok (Bytes.to_string out)
      else
        let hi = hex_value s.[2 * i] and lo = hex_value s.[(2 * i) + 1] in
        if hi lor lo > 0x0f then Error Did_error.Invalid_hex
        else (Bytes.set out i (Char.chr ((hi lsl 4) lor lo)); go (i + 1))
    in
    go 0

let is_canonical_hex s =
  String.length s mod 2 = 0 && String.for_all (fun c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) s

let u64_compare = Int64.unsigned_compare
let saturating_sub a b = if u64_compare a b <= 0 then 0L else Int64.sub a b

let saturating_add a b =
  let s = Int64.add a b in
  if u64_compare s a < 0 then -1L else s

let u64_min a b = if u64_compare a b <= 0 then a else b
let u64_to_string v = Printf.sprintf "%Lu" v
