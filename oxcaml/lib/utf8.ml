(* UTF-8 helpers: the Rust code works on `char`s (Unicode scalar values), so the
   port decodes to code points wherever Rust iterates `.chars()`. Input that
   reaches this module always comes from Python `str` or from the JSON/YAML
   parsers, both of which only produce valid UTF-8. *)

let decode (s : string) : int array =
  let out = ref [] in
  let i = ref 0 in
  let n = String.length s in
  while !i < n do
    let d = String.get_utf_8_uchar s !i in
    out := Uchar.to_int (Uchar.utf_decode_uchar d) :: !out;
    i := !i + max 1 (Uchar.utf_decode_length d)
  done;
  Array.of_list (List.rev !out)

let encode_cp (b : Buffer.t) (cp : int) = Buffer.add_utf_8_uchar b (Uchar.of_int cp)

let of_cps (cps : int list) : string =
  let b = Buffer.create 16 in
  List.iter (encode_cp b) cps;
  Buffer.contents b

(* Rust `char::is_control`: the Unicode general category Cc. *)
let is_control cp = cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)

let is_valid_scalar cp = cp >= 0 && cp <= 0x10FFFF && not (cp >= 0xD800 && cp <= 0xDFFF)

(* Simple lowercase mapping for the scripts TypeSec text tends to carry:
   ASCII, Latin-1, Latin Extended-A, Greek and Cyrillic. Rust's
   `str::to_lowercase` covers all of Unicode; code points outside these
   ranges compare as themselves here. *)
let lower_cp cp =
  if cp >= 0x41 && cp <= 0x5A then cp + 32
  else if cp < 0xC0 then cp
  else if (cp >= 0xC0 && cp <= 0xDE) && cp <> 0xD7 then cp + 32
  else if cp >= 0x100 && cp <= 0x17F then
    if (cp >= 0x139 && cp <= 0x148) || (cp >= 0x179 && cp <= 0x17E) then
      (if cp land 1 = 1 then cp + 1 else cp)
    else if cp = 0x130 || cp = 0x131 || cp = 0x138 || cp = 0x149 || cp = 0x17F then cp
    else if cp land 1 = 0 then cp + 1
    else cp
  else if cp >= 0x391 && cp <= 0x3AB && cp <> 0x3A2 then cp + 32
  else if cp >= 0x410 && cp <= 0x42F then cp + 32
  else if cp >= 0x400 && cp <= 0x40F then cp + 80
  else cp

let lowercase (s : string) : string =
  let b = Buffer.create (String.length s) in
  Array.iter (fun cp -> encode_cp b (lower_cp cp)) (decode s);
  Buffer.contents b

let is_ascii s = String.for_all (fun c -> Char.code c < 0x80) s

(* Substring search on bytes; UTF-8 is self-synchronizing so a byte match of
   valid UTF-8 needle is a character match. *)
let contains ~(haystack : string) ~(needle : string) =
  let n = String.length haystack and m = String.length needle in
  if m = 0 then true
  else begin
    let rec go i =
      if i + m > n then false
      else if String.sub haystack i m = needle then true
      else go (i + 1)
    in
    go 0
  end

let starts_with ~prefix s =
  String.length s >= String.length prefix
  && String.sub s 0 (String.length prefix) = prefix

let strip_prefix ~prefix s =
  if starts_with ~prefix s then
    Some (String.sub s (String.length prefix) (String.length s - String.length prefix))
  else None

(* Rust `str::split_once`. *)
let split_once ~sep s =
  let m = String.length sep and n = String.length s in
  let rec go i =
    if i + m > n then None
    else if String.sub s i m = sep then Some (String.sub s 0 i, String.sub s (i + m) (n - i - m))
    else go (i + 1)
  in
  go 0

(* Rust `str::rsplit_once` for a one-character separator. *)
let rsplit_once_char ~sep s =
  match String.rindex_opt s sep with
  | None -> None
  | Some i -> Some (String.sub s 0 i, String.sub s (i + 1) (String.length s - i - 1))

(* Rust `str::trim`: strips Unicode White_Space; ASCII whitespace plus the
   common Unicode spaces are handled. *)
let is_white cp =
  (cp >= 0x09 && cp <= 0x0D) || cp = 0x20 || cp = 0x85 || cp = 0xA0 || cp = 0x1680
  || (cp >= 0x2000 && cp <= 0x200A) || cp = 0x2028 || cp = 0x2029 || cp = 0x202F
  || cp = 0x205F || cp = 0x3000

let trim s =
  let cps = decode s in
  let n = Array.length cps in
  let i = ref 0 and j = ref (n - 1) in
  while !i < n && is_white cps.(!i) do incr i done;
  while !j >= !i && is_white cps.(!j) do decr j done;
  of_cps (Array.to_list (Array.sub cps !i (!j - !i + 1)))
