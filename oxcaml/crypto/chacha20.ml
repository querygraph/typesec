let mask = 0xffffffff
let[@inline] rotl x n = ((x lsl n) lor (x lsr (32 - n))) land mask

let quarter s a b c d =
  s.(a) <- (s.(a) + s.(b)) land mask; s.(d) <- rotl (s.(d) lxor s.(a)) 16;
  s.(c) <- (s.(c) + s.(d)) land mask; s.(b) <- rotl (s.(b) lxor s.(c)) 12;
  s.(a) <- (s.(a) + s.(b)) land mask; s.(d) <- rotl (s.(d) lxor s.(a)) 8;
  s.(c) <- (s.(c) + s.(d)) land mask; s.(b) <- rotl (s.(b) lxor s.(c)) 7

let word s i = Int32.to_int (String.get_int32_le s i) land mask

let check key nonce =
  if String.length key <> 32 then invalid_arg "ChaCha20: key must be 32 bytes";
  if String.length nonce <> 12 then invalid_arg "ChaCha20: nonce must be 12 bytes"

let block_unchecked key nonce counter =
  let init =
    [| 0x61707865; 0x3320646e; 0x79622d32; 0x6b206574;
       word key 0; word key 4; word key 8; word key 12;
       word key 16; word key 20; word key 24; word key 28;
       counter land mask; word nonce 0; word nonce 4; word nonce 8 |]
  in
  let s = Array.copy init in
  for _ = 1 to 10 do
    quarter s 0 4 8 12; quarter s 1 5 9 13; quarter s 2 6 10 14; quarter s 3 7 11 15;
    quarter s 0 5 10 15; quarter s 1 6 11 12; quarter s 2 7 8 13; quarter s 3 4 9 14
  done;
  let out = Bytes.create 64 in
  for i = 0 to 15 do
    Bytes.set_int32_le out (4 * i) (Int32.of_int ((s.(i) + init.(i)) land mask))
  done;
  Bytes.unsafe_to_string out

let block ~key ~nonce ~counter =
  check key nonce;
  block_unchecked key nonce counter

let xor ~key ~nonce ~counter data =
  check key nonce;
  let n = String.length data in
  let blocks = (n + 63) / 64 in
  if counter < 0 || counter + blocks - 1 > mask then invalid_arg "ChaCha20: counter overflow";
  let out = Bytes.create n in
  for b = 0 to blocks - 1 do
    let ks = block_unchecked key nonce (counter + b) in
    let off = 64 * b in
    for i = 0 to min 64 (n - off) - 1 do
      Bytes.unsafe_set out (off + i)
        (Char.unsafe_chr (Char.code (String.unsafe_get data (off + i)) lxor Char.code (String.unsafe_get ks i)))
    done
  done;
  Bytes.unsafe_to_string out
