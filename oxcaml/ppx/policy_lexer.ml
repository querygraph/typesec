(* Rust token trees for the `policy!` DSL, read from the string payload of
   [%%typesec_policy]: identifiers, string literals (with Rust escapes and raw
   strings), other literals, punctuation, and (), [], {} groups. Comments
   (line, nested block and doc comments alike) are skipped. Offsets are byte
   offsets into the payload, mapped to source locations by the caller. *)

type tree =
  | Ident of string * int * int
  | Str of string * int * int (* unescaped value *)
  | Lit of int * int (* any other literal: numbers, chars, byte strings *)
  | Punct of char * int * int
  | Group of char * tree list * int * int (* opening delimiter, contents *)

exception Error of string * int * int

let span = function Ident (_, a, b) | Str (_, a, b) | Lit (a, b) | Punct (_, a, b) | Group (_, _, a, b) -> (a, b)
let err a b fmt = Printf.ksprintf (fun m -> raise (Error (m, a, b))) fmt
let is_id_start c = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c = '_' || Char.code c >= 0x80
let is_id c = is_id_start c || (c >= '0' && c <= '9')

let lex (src : string) : tree list =
  let n = String.length src in
  let peek i = if i < n then Some src.[i] else None in
  let rec skip_block i depth start =
    if i + 1 >= n then err start n "unterminated block comment"
    else if src.[i] = '*' && src.[i + 1] = '/' then if depth = 1 then i + 2 else skip_block (i + 2) (depth - 1) start
    else if src.[i] = '/' && src.[i + 1] = '*' then skip_block (i + 2) (depth + 1) start
    else skip_block (i + 1) depth start
  in
  (* a "..." literal body starting after the quote; returns value, end *)
  let string_body start i =
    let b = Buffer.create 16 in
    let rec go i =
      match peek i with
      | None -> err start n "unterminated double quote string"
      | Some '"' -> (Buffer.contents b, i + 1)
      | Some '\\' -> (
          match peek (i + 1) with
          | Some 'n' -> Buffer.add_char b '\n'; go (i + 2)
          | Some 'r' -> Buffer.add_char b '\r'; go (i + 2)
          | Some 't' -> Buffer.add_char b '\t'; go (i + 2)
          | Some '0' -> Buffer.add_char b '\000'; go (i + 2)
          | Some ('\\' | '\'' | '"' as c) -> Buffer.add_char b c; go (i + 2)
          | Some 'x' when i + 3 < n -> (
              match int_of_string_opt ("0x" ^ String.sub src (i + 2) 2) with
              | Some v when v <= 0x7f -> Buffer.add_char b (Char.chr v); go (i + 4)
              | _ -> err i (i + 4) "out of range hex escape")
          | Some 'u' when peek (i + 2) = Some '{' -> (
              match String.index_from_opt src (i + 3) '}' with
              | None -> err i n "unterminated unicode escape"
              | Some close -> (
                  let digits = String.concat "" (String.split_on_char '_' (String.sub src (i + 3) (close - i - 3))) in
                  match int_of_string_opt ("0x" ^ digits) with
                  | Some v when digits <> "" && String.length digits <= 6 && Uchar.is_valid v ->
                      Buffer.add_utf_8_uchar b (Uchar.of_int v); go (close + 1)
                  | _ -> err i (close + 1) "invalid unicode character escape"))
          | Some '\n' ->
              let rec ws j = match peek j with Some (' ' | '\t' | '\n' | '\r') -> ws (j + 1) | _ -> j in
              go (ws (i + 2))
          | _ -> err i (i + 2) "unknown character escape")
      | Some '\r' when peek (i + 1) <> Some '\n' -> err i (i + 1) "bare CR not allowed in string"
      | Some c -> Buffer.add_char b c; go (i + 1)
    in
    go i
  in
  let raw_string start i =
    (* at i: hashes then '"' *)
    let rec hashes j = if peek j = Some '#' then hashes (j + 1) else j in
    let j = hashes i in
    let k = j - i in
    if peek j <> Some '"' then err start (j + 1) "found invalid character; only `#` is allowed in raw string delimitation";
    let close = "\"" ^ String.make k '#' in
    let rec find p =
      if p + String.length close > n then err start n "unterminated raw string"
      else if String.sub src p (String.length close) = close then p
      else find (p + 1)
    in
    let e = find (j + 1) in
    (String.sub src (j + 1) (e - j - 1), e + String.length close)
  in
  let skip_suffix i = let rec go j = if j < n && is_id src.[j] then go (j + 1) else j in go i in
  (* returns trees up to the closing delimiter [close] (or end) and the index after it *)
  let rec seq i close opened acc =
    match peek i with
    | None -> (
        match close with
        | None -> (List.rev acc, n)
        | Some _ -> err opened (opened + 1) "this file contains an unclosed delimiter")
    | Some (' ' | '\t' | '\n' | '\r') -> seq (i + 1) close opened acc
    | Some '/' when peek (i + 1) = Some '/' ->
        let e = match String.index_from_opt src i '\n' with Some e -> e | None -> n in
        seq e close opened acc
    | Some '/' when peek (i + 1) = Some '*' -> seq (skip_block (i + 2) 1 i) close opened acc
    | Some (('(' | '[' | '{') as o) ->
        let c = match o with '(' -> ')' | '[' -> ']' | _ -> '}' in
        let inner, e = seq (i + 1) (Some c) i [] in
        seq e close opened (Group (o, inner, i, e) :: acc)
    | Some ((')' | ']' | '}') as c) ->
        if close = Some c then (List.rev acc, i + 1) else err i (i + 1) "unexpected closing delimiter: `%c`" c
    | Some '"' ->
        let v, e = string_body i (i + 1) in
        let e' = skip_suffix e in
        if e' > e then seq e' close opened (Lit (i, e') :: acc) else seq e close opened (Str (v, i, e) :: acc)
    | Some 'r' when peek (i + 1) = Some '"' || (peek (i + 1) = Some '#' && (peek (i + 2) = Some '"' || peek (i + 2) = Some '#')) ->
        let v, e = raw_string i (i + 1) in
        seq e close opened (Str (v, i, e) :: acc)
    | Some ('b' | 'c') when peek (i + 1) = Some '"' ->
        let _, e = string_body i (i + 2) in
        seq e close opened (Lit (i, e) :: acc)
    | Some 'r' when peek (i + 1) = Some '#' && (match peek (i + 2) with Some c -> is_id_start c | None -> false) ->
        let e = skip_suffix (i + 2) in
        seq e close opened (Ident (String.sub src (i + 2) (e - i - 2), i, e) :: acc)
    | Some c when is_id_start c ->
        let e = skip_suffix i in
        let word = String.sub src i (e - i) in
        if word = "_" then seq e close opened (Punct ('_', i, e) :: acc) else seq e close opened (Ident (word, i, e) :: acc)
    | Some c when c >= '0' && c <= '9' ->
        let e = skip_suffix i in
        seq e close opened (Lit (i, e) :: acc)
    | Some '\'' -> (
        (* a char literal 'x' / '\n', or a lifetime 'a *)
        match String.index_from_opt src (i + 1) '\'' with
        | Some e when e - i <= 12 && not (String.contains (String.sub src i (e - i)) ' ') -> seq (e + 1) close opened (Lit (i, e + 1) :: acc)
        | _ -> seq (skip_suffix (i + 1)) close opened (Lit (i, skip_suffix (i + 1)) :: acc))
    | Some c -> seq (i + 1) close opened (Punct (c, i, i + 1) :: acc)
  in
  fst (seq 0 None 0 [])
