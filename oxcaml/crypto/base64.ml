type config = { alphabet : string; pad : bool; table : int array }

let make alphabet pad =
  let table = Array.make 256 (-1) in
  String.iteri (fun i c -> table.(Char.code c) <- i) alphabet;
  { alphabet; pad; table }

let std_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
let url_alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
let standard = make std_alpha true
let standard_no_pad = make std_alpha false
let url_safe = make url_alpha true
let url_safe_no_pad = make url_alpha false

type error =
  | Invalid_byte of int * char
  | Invalid_length of int
  | Invalid_last_symbol of int * char
  | Invalid_padding

let error_to_string = function
  | Invalid_byte (i, b) -> Printf.sprintf "Invalid symbol %d, offset %d." (Char.code b) i
  | Invalid_length n -> Printf.sprintf "Invalid input length: %d" n
  | Invalid_last_symbol (i, b) -> Printf.sprintf "Invalid last symbol %d, offset %d." (Char.code b) i
  | Invalid_padding -> "Invalid padding"

let encoded_len cfg n =
  let full = n / 3 * 4 in
  match n mod 3 with 0 -> full | r -> if cfg.pad then full + 4 else full + r + 1

let encode cfg s =
  let n = String.length s in
  let out = Buffer.create (encoded_len cfg n) in
  let sym v = Buffer.add_char out cfg.alphabet.[v land 63] in
  let byte i = Char.code s.[i] in
  let i = ref 0 in
  while !i + 3 <= n do
    let v = (byte !i lsl 16) lor (byte (!i + 1) lsl 8) lor byte (!i + 2) in
    sym (v lsr 18); sym (v lsr 12); sym (v lsr 6); sym v;
    i := !i + 3
  done;
  (match n - !i with
   | 1 ->
       let v = byte !i lsl 16 in
       sym (v lsr 18); sym (v lsr 12);
       if cfg.pad then Buffer.add_string out "=="
   | 2 ->
       let v = (byte !i lsl 16) lor (byte (!i + 1) lsl 8) in
       sym (v lsr 18); sym (v lsr 12); sym (v lsr 6);
       if cfg.pad then Buffer.add_char out '='
   | _ -> ());
  Buffer.contents out

exception Fail of error

(* Mirrors base64 0.22 [decode_helper]: an early check of a lone trailing
   symbol, then the complete non-terminal quads left to right, then
   [decode_suffix] on the final 1..4 bytes. *)
let decode cfg s =
  let len = String.length s in
  let value i =
    let v = cfg.table.(Char.code s.[i]) in
    if v < 0 then raise (Fail (Invalid_byte (i, s.[i]))) else v
  in
  try
    let rem = len mod 4 in
    if rem = 1 && s.[len - 1] <> '=' && cfg.table.(Char.code s.[len - 1]) < 0 then
      raise (Fail (Invalid_byte (len - 1, s.[len - 1])));
    let quads = max 0 (len - rem - if rem = 0 then 4 else 0) in
    let out = Buffer.create ((len / 4 + 1) * 3) in
    let i = ref 0 in
    while !i < quads do
      let a = value !i and b = value (!i + 1) and c = value (!i + 2) and d = value (!i + 3) in
      let v = (a lsl 18) lor (b lsl 12) lor (c lsl 6) lor d in
      Buffer.add_char out (Char.chr (v lsr 16));
      Buffer.add_char out (Char.chr ((v lsr 8) land 0xff));
      Buffer.add_char out (Char.chr (v land 0xff));
      i := !i + 4
    done;
    (* Suffix. *)
    let morsels = Array.make 4 0 in
    let n_morsels = ref 0 and n_pad = ref 0 and first_pad = ref 0 and last = ref '\000' in
    for k = quads to len - 1 do
      let leftover = k - quads in
      let b = s.[k] in
      if b = '=' then begin
        if leftover < 2 then raise (Fail (Invalid_byte (k, b)));
        if !n_pad = 0 then first_pad := leftover;
        incr n_pad
      end
      else begin
        if !n_pad > 0 then raise (Fail (Invalid_byte (quads + !first_pad, '=')));
        last := b;
        let v = cfg.table.(Char.code b) in
        if v < 0 then raise (Fail (Invalid_byte (k, b)));
        morsels.(!n_morsels) <- v;
        incr n_morsels
      end
    done;
    if len > 0 && !n_morsels < 2 then raise (Fail (Invalid_length (quads + !n_morsels)));
    if cfg.pad then (if (!n_pad + !n_morsels) mod 4 <> 0 then raise (Fail Invalid_padding))
    else if !n_pad > 0 then raise (Fail Invalid_padding);
    let n_bytes = !n_morsels * 6 / 8 in
    let acc =
      (morsels.(0) lsl 26) lor (morsels.(1) lsl 20) lor (morsels.(2) lsl 14) lor (morsels.(3) lsl 8)
    in
    let mask = 0xffffffff lsr (n_bytes * 8) in
    if acc land mask <> 0 then raise (Fail (Invalid_last_symbol (quads + !n_morsels - 1, !last)));
    for j = 0 to n_bytes - 1 do
      Buffer.add_char out (Char.chr ((acc lsr (24 - (8 * j))) land 0xff))
    done;
    Ok (Buffer.contents out)
  with Fail e -> Error e
