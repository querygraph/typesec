let p = Z.(sub (shift_left one 255) (of_int 19))
let reduce x = Z.erem x p
let add a b = reduce (Z.add a b)
let sub a b = reduce (Z.sub a b)
let mul a b = reduce (Z.mul a b)
let sq a = mul a a
let neg a = reduce (Z.neg a)
let pow a e = Z.powm a e p
let inv a = pow a (Z.sub p (Z.of_int 2))
let sqrt_m1 = pow (Z.of_int 2) (Z.div (Z.pred p) (Z.of_int 4))
let is_negative x = Z.testbit (reduce x) 0

let of_bytes s =
  if String.length s <> 32 then invalid_arg "Field25519.of_bytes: need 32 bytes";
  let b = Bytes.of_string s in
  Bytes.set b 31 (Char.chr (Char.code (Bytes.get b 31) land 0x7f));
  reduce (Zbytes.of_le (Bytes.to_string b))

let to_bytes x = Zbytes.to_le (reduce x) 32

let sqrt_ratio_i u v =
  let v3 = mul (sq v) v in
  let v7 = mul (sq v3) v in
  let r = mul (mul u v3) (pow (mul u v7) (Z.div (Z.sub p (Z.of_int 5)) (Z.of_int 8))) in
  let check = mul v (sq r) in
  let correct = Z.equal check (reduce u) in
  let flipped = Z.equal check (neg u) in
  let flipped_i = Z.equal check (neg (mul u sqrt_m1)) in
  let r = if flipped || flipped_i then mul r sqrt_m1 else r in
  let r = if is_negative r then neg r else r in
  (correct || flipped, r)
