module F = Field25519

type secret = string

let a24 = Z.of_int 121665

let clamp k =
  let b = Bytes.of_string k in
  Bytes.set b 0 (Char.chr (Char.code (Bytes.get b 0) land 248));
  Bytes.set b 31 (Char.chr (Char.code (Bytes.get b 31) land 127 lor 64));
  Zbytes.of_le (Bytes.to_string b)

(* RFC 7748 section 5 Montgomery ladder (variable time). *)
let scalar_mult ~scalar ~u =
  if String.length scalar <> 32 || String.length u <> 32 then
    invalid_arg "X25519.scalar_mult: need 32-byte scalar and u";
  let k = clamp scalar in
  let x1 = F.of_bytes u in
  let x2 = ref Z.one and z2 = ref Z.zero and x3 = ref x1 and z3 = ref Z.one in
  let swap = ref false in
  let cswap b =
    if b then begin
      let t = !x2 in x2 := !x3; x3 := t;
      let t = !z2 in z2 := !z3; z3 := t
    end
  in
  for t = 254 downto 0 do
    let kt = Z.testbit k t in
    cswap (!swap <> kt);
    swap := kt;
    let a = F.add !x2 !z2 in
    let aa = F.sq a in
    let b = F.sub !x2 !z2 in
    let bb = F.sq b in
    let e = F.sub aa bb in
    let c = F.add !x3 !z3 and d = F.sub !x3 !z3 in
    let da = F.mul d a and cb = F.mul c b in
    x3 := F.sq (F.add da cb);
    z3 := F.mul x1 (F.sq (F.sub da cb));
    x2 := F.mul aa bb;
    z2 := F.mul e (F.add aa (F.mul a24 e))
  done;
  cswap !swap;
  F.to_bytes (F.mul !x2 (F.inv !z2))

let basepoint = "\009" ^ String.make 31 '\000'
let secret_of_bytes b = if String.length b = 32 then Some b else None
let secret_bytes s = s

let generate () = Random.bytes 32
let public_of_secret s = scalar_mult ~scalar:s ~u:basepoint

let diffie_hellman s peer =
  if String.length peer <> 32 then None else Some (scalar_mult ~scalar:s ~u:peer)

let is_all_zero s = String.for_all (fun c -> c = '\000') s
