type alg = SHA256 | SHA384 | SHA512

let sha256 = Sha256.digest
let sha384 = Sha512.digest384
let sha512 = Sha512.digest

let digest = function SHA256 -> sha256 | SHA384 -> sha384 | SHA512 -> sha512
let digest_size = function SHA256 -> 32 | SHA384 -> 48 | SHA512 -> 64
let block_size = function SHA256 -> Sha256.block_size | SHA384 | SHA512 -> Sha512.block_size

let xor_pad key byte = String.map (fun c -> Char.chr (Char.code c lxor byte)) key

let hmac alg ~key msg =
  let b = block_size alg in
  let key = if String.length key > b then digest alg key else key in
  let key = key ^ String.make (b - String.length key) '\000' in
  let inner = digest alg (xor_pad key 0x36 ^ msg) in
  digest alg (xor_pad key 0x5c ^ inner)

let hmac_verify alg ~key msg ~tag = Ct.equal (hmac alg ~key msg) tag

let mgf1 alg ~seed len =
  let buf = Buffer.create (len + digest_size alg) in
  let counter = ref 0 in
  while Buffer.length buf < len do
    let c = Bytes.create 4 in
    Bytes.set_int32_be c 0 (Int32.of_int !counter);
    Buffer.add_string buf (digest alg (seed ^ Bytes.to_string c));
    incr counter
  done;
  Buffer.sub buf 0 len
