(* Rust's text formatting that `generate_rust` relies on, reproduced so the
   OCaml generator is byte-identical: [debug] is `format!("{:?}", s)` for a
   `&str`, [uppercase] is `char::to_uppercase`. Both read the tables dumped
   from the pinned toolchain (Unicode_tables). *)

let hex_ints s = List.map (fun h -> int_of_string ("0x" ^ h)) s

(* Sorted, disjoint (lo, hi) ranges of non-ASCII scalars Debug escapes. *)
let escaped_ranges : (int * int) array Lazy.t =
  lazy
    (String.split_on_char ',' Unicode_tables.escaped
    |> List.map (fun item ->
           match hex_ints (String.split_on_char '-' item) with
           | [ a ] -> (a, a)
           | [ a; b ] -> (a, b)
           | _ -> invalid_arg "Unicode_tables.escaped")
    |> Array.of_list)

let uppercase_table : (int, int list) Hashtbl.t Lazy.t =
  lazy
    (let t = Hashtbl.create 2048 in
     String.split_on_char ',' Unicode_tables.uppercase
     |> List.iter (fun item ->
            match String.split_on_char ':' item with
            | [ cp; up ] -> Hashtbl.replace t (int_of_string ("0x" ^ cp)) (hex_ints (String.split_on_char '.' up))
            | _ -> invalid_arg "Unicode_tables.uppercase");
     t)

let is_escaped cp =
  let r = Lazy.force escaped_ranges in
  let rec go lo hi =
    if lo > hi then false
    else
      let mid = (lo + hi) / 2 in
      let a, b = r.(mid) in
      if cp < a then go lo (mid - 1) else if cp > b then go (mid + 1) hi else true
  in
  go 0 (Array.length r - 1)

let uppercase (cp : int) : int list =
  if cp >= Char.code 'a' && cp <= Char.code 'z' then [ cp - 32 ]
  else if cp < 0x80 then [ cp ]
  else Option.value (Hashtbl.find_opt (Lazy.force uppercase_table) cp) ~default:[ cp ]

let add_cp b cp = Buffer.add_utf_8_uchar b (Uchar.of_int cp)

(* `impl Debug for str`: wraps in double quotes; tab, CR, LF, backslash,
   double quote and NUL get their short escapes; every other control
   or non-printable / grapheme-extending scalar as `\u{hex}`; `'` is kept. *)
let debug (s : string) : string =
  let b = Buffer.create (String.length s + 2) in
  Buffer.add_char b '"';
  Array.iter
    (fun cp ->
      match cp with
      | 0x09 -> Buffer.add_string b "\\t"
      | 0x0d -> Buffer.add_string b "\\r"
      | 0x0a -> Buffer.add_string b "\\n"
      | 0x5c -> Buffer.add_string b "\\\\"
      | 0x22 -> Buffer.add_string b "\\\""
      | 0x00 -> Buffer.add_string b "\\0"
      | cp when cp < 0x20 || cp = 0x7f || (cp >= 0x80 && is_escaped cp) -> Printf.bprintf b "\\u{%x}" cp
      | cp -> add_cp b cp)
    (Typesec.Utf8.decode s);
  Buffer.add_char b '"';
  Buffer.contents b

(* `to_pascal_case` in codegen.rs: split on `_` / `-`, drop empty parts,
   uppercase the first char of each (Unicode, possibly several chars). *)
let pascal_case (s : string) : string =
  let b = Buffer.create (String.length s) in
  String.split_on_char '_' s
  |> List.concat_map (String.split_on_char '-')
  |> List.iter (fun part ->
         match Array.to_list (Typesec.Utf8.decode part) with
         | [] -> ()
         | first :: rest ->
             List.iter (add_cp b) (uppercase first);
             List.iter (add_cp b) rest);
  Buffer.contents b
