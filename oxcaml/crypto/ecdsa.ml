type curve = P256 | P384

type params = { p : Z.t; a : Z.t; b : Z.t; n : Z.t; gx : Z.t; gy : Z.t; len : int }

let h = Z.of_string

let p256 =
  let p = h "0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff" in
  { p; a = Z.sub p (Z.of_int 3);
    b = h "0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
    n = h "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    gx = h "0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
    gy = h "0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"; len = 32 }

let p384 =
  let p = h "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff" in
  { p; a = Z.sub p (Z.of_int 3);
    b = h "0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef";
    n = h "0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    gx = h "0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7";
    gy = h "0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";
    len = 48 }

let params = function P256 -> p256 | P384 -> p384
let coordinate_size c = (params c).len
let hash_of = function P256 -> Hash.SHA256 | P384 -> Hash.SHA384

(* Affine points; [None] is the point at infinity. *)
let on_curve c x y =
  let m v = Z.erem v c.p in
  Z.equal (m (Z.mul y y)) (m (Z.add (Z.mul (Z.add (Z.mul x x) c.a) x) c.b))

let on_curve_base curve = let c = params curve in on_curve c c.gx c.gy

let add c p q =
  let m v = Z.erem v c.p in
  match (p, q) with
  | None, r | r, None -> r
  | Some (x1, y1), Some (x2, y2) ->
      if Z.equal x1 x2 && not (Z.equal y1 y2) then None
      else if Z.equal x1 x2 && Z.sign y1 = 0 then None
      else
        let lambda =
          if Z.equal x1 x2 then
            m (Z.mul (Z.add (Z.mul (Z.of_int 3) (Z.mul x1 x1)) c.a) (Z.invert (Z.mul (Z.of_int 2) y1) c.p))
          else m (Z.mul (Z.sub y2 y1) (Z.invert (m (Z.sub x2 x1)) c.p))
        in
        let x3 = m (Z.sub (Z.sub (Z.mul lambda lambda) x1) x2) in
        Some (x3, m (Z.sub (Z.mul lambda (Z.sub x1 x3)) y1))

let mul c k pt =
  let acc = ref None in
  for i = Z.numbits k - 1 downto 0 do
    acc := add c !acc !acc;
    if Z.testbit k i then acc := add c !acc pt
  done;
  !acc

let verify curve ~public_key ~msg ~signature =
  let c = params curve in
  String.length public_key = 1 + (2 * c.len)
  && public_key.[0] = '\x04'
  && String.length signature = 2 * c.len
  &&
  let x = Zbytes.of_be (String.sub public_key 1 c.len) in
  let y = Zbytes.of_be (String.sub public_key (1 + c.len) c.len) in
  let r = Zbytes.of_be (String.sub signature 0 c.len) in
  let s = Zbytes.of_be (String.sub signature c.len c.len) in
  Z.lt x c.p && Z.lt y c.p && on_curve c x y
  && Z.sign r > 0 && Z.lt r c.n && Z.sign s > 0 && Z.lt s c.n
  &&
  let e = Z.erem (Zbytes.of_be (Hash.digest (hash_of curve) msg)) c.n in
  let w = Z.invert s c.n in
  let u1 = Z.erem (Z.mul e w) c.n and u2 = Z.erem (Z.mul r w) c.n in
  match add c (mul c u1 (Some (c.gx, c.gy))) (mul c u2 (Some (x, y))) with
  | None -> false
  | Some (rx, _) -> Z.equal (Z.erem rx c.n) r
