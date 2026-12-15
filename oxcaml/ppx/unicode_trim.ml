(* Rust `str::trim`: strips Unicode White_Space from both ends. *)

let white = [ 0x09; 0x0a; 0x0b; 0x0c; 0x0d; 0x20; 0x85; 0xa0; 0x1680; 0x2000; 0x2001; 0x2002; 0x2003; 0x2004;
              0x2005; 0x2006; 0x2007; 0x2008; 0x2009; 0x200a; 0x2028; 0x2029; 0x202f; 0x205f; 0x3000 ]

(* The white-space scalar starting at byte [i] and its length, if any. *)
let white_at s i =
  let d = String.get_utf_8_uchar s i in
  if Uchar.utf_decode_is_valid d && List.mem (Uchar.to_int (Uchar.utf_decode_uchar d)) white then
    Some (Uchar.utf_decode_length d)
  else None

let white_ending_at s j =
  (* the scalar that ends just before byte [j] *)
  let rec start k = if k > 0 && Char.code s.[k] land 0xc0 = 0x80 then start (k - 1) else k in
  if j = 0 then None
  else
    let k = start (j - 1) in
    match white_at s k with Some len when k + len = j -> Some k | _ -> None

let trim s =
  let n = String.length s in
  let rec left i = if i >= n then n else match white_at s i with Some l -> left (i + l) | None -> i in
  let rec right j = if j <= 0 then 0 else match white_ending_at s j with Some k -> right k | None -> j in
  let a = left 0 in
  let z = max a (right n) in
  String.sub s a (z - a)
