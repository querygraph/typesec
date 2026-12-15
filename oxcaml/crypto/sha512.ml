(* SHA-512 / SHA-384 on Int64 (wrapping arithmetic is exactly mod 2^64). *)

let block_size = 128

let k =
  [| 0x428a2f98d728ae22L; 0x7137449123ef65cdL; 0xb5c0fbcfec4d3b2fL; 0xe9b5dba58189dbbcL;
     0x3956c25bf348b538L; 0x59f111f1b605d019L; 0x923f82a4af194f9bL; 0xab1c5ed5da6d8118L;
     0xd807aa98a3030242L; 0x12835b0145706fbeL; 0x243185be4ee4b28cL; 0x550c7dc3d5ffb4e2L;
     0x72be5d74f27b896fL; 0x80deb1fe3b1696b1L; 0x9bdc06a725c71235L; 0xc19bf174cf692694L;
     0xe49b69c19ef14ad2L; 0xefbe4786384f25e3L; 0x0fc19dc68b8cd5b5L; 0x240ca1cc77ac9c65L;
     0x2de92c6f592b0275L; 0x4a7484aa6ea6e483L; 0x5cb0a9dcbd41fbd4L; 0x76f988da831153b5L;
     0x983e5152ee66dfabL; 0xa831c66d2db43210L; 0xb00327c898fb213fL; 0xbf597fc7beef0ee4L;
     0xc6e00bf33da88fc2L; 0xd5a79147930aa725L; 0x06ca6351e003826fL; 0x142929670a0e6e70L;
     0x27b70a8546d22ffcL; 0x2e1b21385c26c926L; 0x4d2c6dfc5ac42aedL; 0x53380d139d95b3dfL;
     0x650a73548baf63deL; 0x766a0abb3c77b2a8L; 0x81c2c92e47edaee6L; 0x92722c851482353bL;
     0xa2bfe8a14cf10364L; 0xa81a664bbc423001L; 0xc24b8b70d0f89791L; 0xc76c51a30654be30L;
     0xd192e819d6ef5218L; 0xd69906245565a910L; 0xf40e35855771202aL; 0x106aa07032bbd1b8L;
     0x19a4c116b8d2d0c8L; 0x1e376c085141ab53L; 0x2748774cdf8eeb99L; 0x34b0bcb5e19b48a8L;
     0x391c0cb3c5c95a63L; 0x4ed8aa4ae3418acbL; 0x5b9cca4f7763e373L; 0x682e6ff3d6b2b8a3L;
     0x748f82ee5defb2fcL; 0x78a5636f43172f60L; 0x84c87814a1f0ab72L; 0x8cc702081a6439ecL;
     0x90befffa23631e28L; 0xa4506cebde82bde9L; 0xbef9a3f7b2c67915L; 0xc67178f2e372532bL;
     0xca273eceea26619cL; 0xd186b8c721c0c207L; 0xeada7dd6cde0eb1eL; 0xf57d4f7fee6ed178L;
     0x06f067aa72176fbaL; 0x0a637dc5a2c898a6L; 0x113f9804bef90daeL; 0x1b710b35131c471bL;
     0x28db77f523047d84L; 0x32caab7b40c72493L; 0x3c9ebe0a15c9bebcL; 0x431d67c49c100d4cL;
     0x4cc5d4becb3e42b6L; 0x597f299cfc657e2aL; 0x5fcb6fab3ad6faecL; 0x6c44198c4a475817L |]

type ctx = {
  h : int64 array;
  out_len : int;
  buf : Bytes.t;
  mutable buf_len : int;
  mutable total : int;
  mutable finished : bool;
}

let make iv out_len =
  { h = Array.copy iv; out_len; buf = Bytes.create block_size; buf_len = 0; total = 0; finished = false }

let iv512 =
  [| 0x6a09e667f3bcc908L; 0xbb67ae8584caa73bL; 0x3c6ef372fe94f82bL; 0xa54ff53a5f1d36f1L;
     0x510e527fade682d1L; 0x9b05688c2b3e6c1fL; 0x1f83d9abfb41bd6bL; 0x5be0cd19137e2179L |]

let iv384 =
  [| 0xcbbb9d5dc1059ed8L; 0x629a292a367cd507L; 0x9159015a3070dd17L; 0x152fecd8f70e5939L;
     0x67332667ffc00b31L; 0x8eb44a8768581511L; 0xdb0c2e0d64f98fa7L; 0x47b5481dbefa4fa4L |]

let init () = make iv512 64
let init384 () = make iv384 48

let[@inline] rotr x n = Int64.logor (Int64.shift_right_logical x n) (Int64.shift_left x (64 - n))

let compress h (block : Bytes.t) off =
  let open Int64 in
  let w = Array.make 80 0L in
  for i = 0 to 15 do
    w.(i) <- Bytes.get_int64_be block (off + (8 * i))
  done;
  for i = 16 to 79 do
    let x = w.(i - 15) and y = w.(i - 2) in
    let s0 = logxor (logxor (rotr x 1) (rotr x 8)) (shift_right_logical x 7) in
    let s1 = logxor (logxor (rotr y 19) (rotr y 61)) (shift_right_logical y 6) in
    w.(i) <- add (add w.(i - 16) s0) (add w.(i - 7) s1)
  done;
  let a = ref h.(0) and b = ref h.(1) and c = ref h.(2) and d = ref h.(3) in
  let e = ref h.(4) and f = ref h.(5) and g = ref h.(6) and hh = ref h.(7) in
  for i = 0 to 79 do
    let s1 = logxor (logxor (rotr !e 14) (rotr !e 18)) (rotr !e 41) in
    let ch = logxor (logand !e !f) (logand (lognot !e) !g) in
    let t1 = add (add !hh s1) (add (add ch k.(i)) w.(i)) in
    let s0 = logxor (logxor (rotr !a 28) (rotr !a 34)) (rotr !a 39) in
    let maj = logxor (logxor (logand !a !b) (logand !a !c)) (logand !b !c) in
    let t2 = add s0 maj in
    hh := !g; g := !f; f := !e;
    e := add !d t1;
    d := !c; c := !b; b := !a;
    a := add t1 t2
  done;
  h.(0) <- add h.(0) !a; h.(1) <- add h.(1) !b; h.(2) <- add h.(2) !c; h.(3) <- add h.(3) !d;
  h.(4) <- add h.(4) !e; h.(5) <- add h.(5) !f; h.(6) <- add h.(6) !g; h.(7) <- add h.(7) !hh

let feed_bytes ctx (src : Bytes.t) off len =
  ctx.total <- ctx.total + len;
  let off = ref off and len = ref len in
  if ctx.buf_len > 0 then begin
    let take = min !len (block_size - ctx.buf_len) in
    Bytes.blit src !off ctx.buf ctx.buf_len take;
    ctx.buf_len <- ctx.buf_len + take;
    off := !off + take;
    len := !len - take;
    if ctx.buf_len = block_size then (compress ctx.h ctx.buf 0; ctx.buf_len <- 0)
  end;
  while !len >= block_size do
    compress ctx.h src !off;
    off := !off + block_size;
    len := !len - block_size
  done;
  if !len > 0 then begin
    Bytes.blit src !off ctx.buf 0 !len;
    ctx.buf_len <- !len
  end

let feed ctx s =
  if ctx.finished then invalid_arg "Sha512.feed: context already finished";
  feed_bytes ctx (Bytes.unsafe_of_string s) 0 (String.length s)

let finish ctx =
  if ctx.finished then invalid_arg "Sha512.finish: context already finished";
  ctx.finished <- true;
  (* 128-bit big-endian length; OCaml strings cannot reach 2^61 bytes. *)
  let bit_len = ctx.total * 8 in
  let pad_len = if ctx.buf_len < 112 then 112 - ctx.buf_len else 240 - ctx.buf_len in
  let pad = Bytes.make (pad_len + 16) '\000' in
  Bytes.set pad 0 '\x80';
  Bytes.set_int64_be pad (pad_len + 8) (Int64.of_int bit_len);
  feed_bytes ctx pad 0 (Bytes.length pad);
  let out = Bytes.create 64 in
  Array.iteri (fun i v -> Bytes.set_int64_be out (8 * i) v) ctx.h;
  Bytes.sub_string out 0 ctx.out_len

let digest s = let c = init () in feed c s; finish c
let digest384 s = let c = init384 () in feed c s; finish c
