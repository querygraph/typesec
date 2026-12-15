module E = Edwards25519

type secret_key = { seed : string; scalar : Z.t; prefix : string; public : string }
type public_key = { bytes : string; point : E.point }

let reduce_l h = Z.erem (Zbytes.of_le h) E.order

let clamp h =
  let b = Bytes.of_string (String.sub h 0 32) in
  Bytes.set b 0 (Char.chr (Char.code (Bytes.get b 0) land 248));
  Bytes.set b 31 (Char.chr (Char.code (Bytes.get b 31) land 127 lor 64));
  Zbytes.of_le (Bytes.to_string b)

let secret_key_of_seed seed =
  if String.length seed <> 32 then None
  else
    let h = Sha512.digest seed in
    let scalar = clamp h in
    let public = E.compress (E.scalar_mul scalar E.base) in
    Some { seed; scalar; prefix = String.sub h 32 32; public }

let seed k = k.seed

let generate () =
  match Random.bytes 32 with
  | Error e -> Error e
  | Ok s -> ( match secret_key_of_seed s with Some k -> Ok k | None -> Error "bad seed length")

let public_key_bytes k = k.public

let public_key_of_bytes b =
  if String.length b <> 32 then Error "signature error: PublicKey must be 32 bytes in length"
  else
    match E.decompress b with
    | Some point -> Ok { bytes = b; point }
    | None -> Error "signature error: Cannot decompress Edwards point"

let public_key k =
  match public_key_of_bytes k.public with Ok p -> p | Error e -> failwith e

let public_key_to_bytes p = p.bytes

let sign k msg =
  let r = reduce_l (Sha512.digest (k.prefix ^ msg)) in
  let r_enc = E.compress (E.scalar_mul r E.base) in
  let c = reduce_l (Sha512.digest (r_enc ^ k.public ^ msg)) in
  let s = Z.erem (Z.add r (Z.mul c k.scalar)) E.order in
  r_enc ^ Zbytes.to_le s 32

let verify pk ~msg ~signature =
  String.length signature = 64
  &&
  let r_bytes = String.sub signature 0 32 in
  let s = Zbytes.of_le (String.sub signature 32 32) in
  Z.lt s E.order
  &&
  let c = reduce_l (Sha512.digest (r_bytes ^ pk.bytes ^ msg)) in
  let r' = E.add (E.scalar_mul s E.base) (E.scalar_mul c (E.neg pk.point)) in
  String.equal (E.compress r') r_bytes
