let p = Z.(sub (shift_left one 130) (of_int 5))
let clamp_mask = Z.of_string "0x0ffffffc0ffffffc0ffffffc0fffffff"
let two128 = Z.shift_left Z.one 128

let mac ~key msg =
  if String.length key <> 32 then invalid_arg "Poly1305: key must be 32 bytes";
  let r = Z.logand (Zbytes.of_le (String.sub key 0 16)) clamp_mask in
  let s = Zbytes.of_le (String.sub key 16 16) in
  let n = String.length msg in
  let acc = ref Z.zero in
  let off = ref 0 in
  while !off < n do
    let len = min 16 (n - !off) in
    let block = Z.add (Zbytes.of_le (String.sub msg !off len)) (Z.shift_left Z.one (8 * len)) in
    acc := Z.erem (Z.mul (Z.add !acc block) r) p;
    off := !off + len
  done;
  Zbytes.to_le (Z.erem (Z.add !acc s) two128) 16
