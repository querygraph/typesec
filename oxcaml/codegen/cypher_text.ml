(* grust-cypher's `strip_cypher_comments` and `split_cypher_statements`:
   `//` and `/* */` comments go (newlines inside them stay), statements split
   on `;` outside '…' / "…" literals, trimmed, empty ones dropped. *)

exception Syntax of string

let strip_comments (s : string) : string =
  let b = Buffer.create (String.length s) and n = String.length s in
  let next i = if i + 1 < n then Some s.[i + 1] else None in
  let rec go i mode quote escaped =
    if i >= n then (if mode = `Block then raise (Syntax "Cypher statement has an unterminated block comment"))
    else
      let c = s.[i] in
      match mode with
      | `Line -> if c = '\n' then (Buffer.add_char b c; go (i + 1) `Code None false) else go (i + 1) `Line None false
      | `Block ->
          if c = '*' && next i = Some '/' then go (i + 2) `Code None false
          else (if c = '\n' then Buffer.add_char b c; go (i + 1) `Block None false)
      | `Code -> (
          match quote with
          | Some q ->
              Buffer.add_char b c;
              if escaped then go (i + 1) `Code quote false
              else if c = '\\' then go (i + 1) `Code quote true
              else go (i + 1) `Code (if c = q then None else quote) false
          | None ->
              if c = '\'' || c = '"' then (Buffer.add_char b c; go (i + 1) `Code (Some c) false)
              else if c = '/' && next i = Some '/' then go (i + 2) `Line None false
              else if c = '/' && next i = Some '*' then go (i + 2) `Block None false
              else (Buffer.add_char b c; go (i + 1) `Code None false))
  in
  go 0 `Code None false;
  Buffer.contents b

let split_statements (s : string) : string list =
  let n = String.length s and out = ref [] in
  let push a z = let st = Typesec.Utf8.trim (String.sub s a (z - a)) in if st <> "" then out := st :: !out in
  let rec go i start quote escaped =
    if i >= n then (
      if quote <> None then raise (Syntax "Cypher statement has an unterminated string literal");
      push start n)
    else
      let c = s.[i] in
      match quote with
      | Some q ->
          if escaped then go (i + 1) start quote false
          else if c = '\\' then go (i + 1) start quote true
          else go (i + 1) start (if c = q then None else quote) false
      | None ->
          if c = '\'' || c = '"' then go (i + 1) start (Some c) false
          else if c = ';' then (push start i; go (i + 1) (i + 1) None false)
          else go (i + 1) start None false
  in
  go 0 0 None false;
  List.rev !out
