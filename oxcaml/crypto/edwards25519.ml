module F = Field25519

(* Extended coordinates (X:Y:Z:T), x = X/Z, y = Y/Z, xy = T/Z. *)
type point = { x : Z.t; y : Z.t; z : Z.t; t : Z.t }

let d = F.mul (F.neg (Z.of_int 121665)) (F.inv (Z.of_int 121666))
let d2 = F.add d d
let order = Z.(add (shift_left one 252) (of_string "27742317777372353535851937790883648493"))
let identity = { x = Z.zero; y = Z.one; z = Z.one; t = Z.zero }

(* add-2008-hwcd-3: complete for a = -1 and non-square d, so it also doubles. *)
let add p q =
  let a = F.mul (F.sub p.y p.x) (F.sub q.y q.x) in
  let b = F.mul (F.add p.y p.x) (F.add q.y q.x) in
  let c = F.mul (F.mul p.t d2) q.t in
  let dd = F.mul (F.add p.z p.z) q.z in
  let e = F.sub b a and f = F.sub dd c and g = F.add dd c and h = F.add b a in
  { x = F.mul e f; y = F.mul g h; t = F.mul e h; z = F.mul f g }

let neg p = { p with x = F.neg p.x; t = F.neg p.t }

let scalar_mul k p =
  let acc = ref identity in
  for i = Z.numbits k - 1 downto 0 do
    acc := add !acc !acc;
    if Z.testbit k i then acc := add !acc p
  done;
  !acc

let decompress s =
  if String.length s <> 32 then None
  else
    let y = F.of_bytes s in
    let yy = F.sq y in
    let u = F.sub yy Z.one and v = F.add (F.mul yy d) Z.one in
    let ok, x = F.sqrt_ratio_i u v in
    if not ok then None
    else
      let x = if Char.code s.[31] lsr 7 = 1 then F.neg x else x in
      Some { x; y; z = Z.one; t = F.mul x y }

let compress p =
  let zi = F.inv p.z in
  let x = F.mul p.x zi and y = F.mul p.y zi in
  let b = Bytes.of_string (F.to_bytes y) in
  if F.is_negative x then Bytes.set b 31 (Char.chr (Char.code (Bytes.get b 31) lor 0x80));
  Bytes.to_string b

let base =
  let y = F.mul (Z.of_int 4) (F.inv (Z.of_int 5)) in
  match decompress (F.to_bytes y) with Some p -> p | None -> assert false
