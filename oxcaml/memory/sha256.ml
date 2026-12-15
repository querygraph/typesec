(* SHA-256 (FIPS 180-4), the `sha2` crate's `Sha256`. No SHA-2 library is
   available on the OxCaml switch (digestif is an empty guard package), so
   this is a small self-contained implementation. Words are Int32 and
   lengths Int64, not native ints: the module is also compiled by
   js_of_ocaml / wasm_of_ocaml (wasm/js), where an int has 32 or 31 bits.
   Checked against the FIPS test vectors in the unit tests. *)

let k =
  Array.map Int32.of_string
    [| "0x428a2f98"; "0x71374491"; "0xb5c0fbcf"; "0xe9b5dba5"; "0x3956c25b"; "0x59f111f1"; "0x923f82a4"; "0xab1c5ed5";
       "0xd807aa98"; "0x12835b01"; "0x243185be"; "0x550c7dc3"; "0x72be5d74"; "0x80deb1fe"; "0x9bdc06a7"; "0xc19bf174";
       "0xe49b69c1"; "0xefbe4786"; "0x0fc19dc6"; "0x240ca1cc"; "0x2de92c6f"; "0x4a7484aa"; "0x5cb0a9dc"; "0x76f988da";
       "0x983e5152"; "0xa831c66d"; "0xb00327c8"; "0xbf597fc7"; "0xc6e00bf3"; "0xd5a79147"; "0x06ca6351"; "0x14292967";
       "0x27b70a85"; "0x2e1b2138"; "0x4d2c6dfc"; "0x53380d13"; "0x650a7354"; "0x766a0abb"; "0x81c2c92e"; "0x92722c85";
       "0xa2bfe8a1"; "0xa81a664b"; "0xc24b8b70"; "0xc76c51a3"; "0xd192e819"; "0xd6990624"; "0xf40e3585"; "0x106aa070";
       "0x19a4c116"; "0x1e376c08"; "0x2748774c"; "0x34b0bcb5"; "0x391c0cb3"; "0x4ed8aa4a"; "0x5b9cca4f"; "0x682e6ff3";
       "0x748f82ee"; "0x78a5636f"; "0x84c87814"; "0x8cc70208"; "0x90befffa"; "0xa4506ceb"; "0xbef9a3f7"; "0xc67178f2" |]

let ( +: ) = Int32.add
let ( ^: ) = Int32.logxor
let ( &: ) = Int32.logand
let rotr x n = Int32.logor (Int32.shift_right_logical x n) (Int32.shift_left x (32 - n))

type ctx = { h : int32 array; block : Bytes.t; mutable fill : int; mutable length : int64; w : int32 array }

let init () =
  { h =
      Array.map Int32.of_string
        [| "0x6a09e667"; "0xbb67ae85"; "0x3c6ef372"; "0xa54ff53a"; "0x510e527f"; "0x9b05688c"; "0x1f83d9ab"; "0x5be0cd19" |];
    block = Bytes.create 64; fill = 0; length = 0L; w = Array.make 64 0l }

let compress c =
  let w = c.w in
  for i = 0 to 15 do w.(i) <- Bytes.get_int32_be c.block (4 * i) done;
  for i = 16 to 63 do
    let s0 = rotr w.(i - 15) 7 ^: rotr w.(i - 15) 18 ^: Int32.shift_right_logical w.(i - 15) 3 in
    let s1 = rotr w.(i - 2) 17 ^: rotr w.(i - 2) 19 ^: Int32.shift_right_logical w.(i - 2) 10 in
    w.(i) <- w.(i - 16) +: s0 +: w.(i - 7) +: s1
  done;
  let a = ref c.h.(0) and bb = ref c.h.(1) and cc = ref c.h.(2) and d = ref c.h.(3) in
  let e = ref c.h.(4) and f = ref c.h.(5) and g = ref c.h.(6) and hh = ref c.h.(7) in
  for i = 0 to 63 do
    let s1 = rotr !e 6 ^: rotr !e 11 ^: rotr !e 25 in
    let ch = (!e &: !f) ^: (Int32.lognot !e &: !g) in
    let t1 = !hh +: s1 +: ch +: k.(i) +: w.(i) in
    let s0 = rotr !a 2 ^: rotr !a 13 ^: rotr !a 22 in
    let maj = (!a &: !bb) ^: (!a &: !cc) ^: (!bb &: !cc) in
    let t2 = s0 +: maj in
    hh := !g; g := !f; f := !e;
    e := !d +: t1;
    d := !cc; cc := !bb; bb := !a;
    a := t1 +: t2
  done;
  let add i v = c.h.(i) <- c.h.(i) +: v in
  add 0 !a; add 1 !bb; add 2 !cc; add 3 !d; add 4 !e; add 5 !f; add 6 !g; add 7 !hh

let update c (s : string) =
  let n = String.length s in
  c.length <- Int64.add c.length (Int64.of_int n);
  let i = ref 0 in
  while !i < n do
    let take = min (64 - c.fill) (n - !i) in
    Bytes.blit_string s !i c.block c.fill take;
    c.fill <- c.fill + take;
    i := !i + take;
    if c.fill = 64 then (compress c; c.fill <- 0)
  done

(* Raw 32-byte digest. *)
let finish c =
  let bits = Int64.mul c.length 8L in
  update c "\x80";
  while c.fill <> 56 do update c "\x00" done;
  let len = Bytes.create 8 in
  Bytes.set_int64_be len 0 bits;
  update c (Bytes.to_string len);
  let out = Bytes.create 32 in
  Array.iteri (fun i h -> Bytes.set_int32_be out (4 * i) h) c.h;
  Bytes.to_string out

let to_hex raw = String.concat "" (List.init (String.length raw) (fun i -> Printf.sprintf "%02x" (Char.code raw.[i])))

let digest_hex (s : string) =
  let c = init () in
  update c s;
  to_hex (finish c)

(* `format!("sha256:{:x}", Sha256::digest(..))` over the concatenation. *)
let tagged (parts : string list) =
  let c = init () in
  List.iter (update c) parts;
  "sha256:" ^ to_hex (finish c)

(* Big-endian u64 bytes (`u64::to_be_bytes`). *)
let be64 (v : int) =
  let b = Bytes.create 8 in
  Bytes.set_int64_be b 0 (Int64.of_int v);
  Bytes.to_string b
