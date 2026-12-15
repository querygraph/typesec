let rev s =
  let n = String.length s in
  String.init n (fun i -> s.[n - 1 - i])

let of_le s = Z.of_bits s
let of_be s = of_le (rev s)

let to_le n len =
  if Z.sign n < 0 || Z.numbits n > 8 * len then invalid_arg "Zbytes.to_le: value does not fit";
  let bits = Z.to_bits n in
  let have = String.length bits in
  if have >= len then String.sub bits 0 len else bits ^ String.make (len - have) '\000'

let to_be n len = rev (to_le n len)
let byte_length n = (Z.numbits n + 7) / 8
