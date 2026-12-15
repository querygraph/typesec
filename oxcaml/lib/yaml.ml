(* A YAML subset parser for policy documents.

   The Rust workspace parses policies with serde_norway (YAML 1.2). The
   OxCaml switch ships no YAML library, so this module parses the subset that
   policy files use and *fails closed* on everything else (anchors, aliases,
   tags, block scalars, multiple documents): an unsupported construct is a
   load error, never a silently different policy.

   Supported: block mappings and sequences (including `- key: v` compact
   items), flow sequences and mappings, plain / single-quoted / double-quoted
   scalars, comments, a leading `---`. *)

type style = Plain | Quoted

(* Every node carries the 1-based line and column where it starts, so decode
   errors can say "at line L column C" as serde_norway does. *)
type node = { v : value; line : int; col : int }

and value =
  | Scalar of string * style
  | Seq of node list
  | Map of (string * node) list (* source order; duplicates are the decoder's call *)
  | Null_node (* an absent value: `key:` with nothing after it *)

let at line col v = { v; line; col }

exception Error of string

let fail fmt = Printf.ksprintf (fun s -> raise (Error s)) fmt

type line = { no : int; indent : int; text : string }

(* ---- lexical helpers --------------------------------------------------- *)

(* Strip a trailing comment: `#` at the start or after whitespace, outside
   quotes. *)
let strip_comment (s : string) : string =
  let n = String.length s in
  let rec go i quote =
    if i >= n then s
    else
      let c = s.[i] in
      match quote with
      | Some '"' when c = '\\' -> go (i + 2) quote
      | Some q when c = q -> go (i + 1) None
      | Some _ -> go (i + 1) quote
      | None ->
          if c = '#' && (i = 0 || s.[i - 1] = ' ' || s.[i - 1] = '\t') then String.sub s 0 i
          else if (c = '"' || c = '\'') && (i = 0 || String.contains " \t[{,:-" s.[i - 1]) then
            go (i + 1) (Some c)
          else go (i + 1) None
  in
  go 0 None

let rstrip s =
  let n = ref (String.length s) in
  while !n > 0 && (s.[!n - 1] = ' ' || s.[!n - 1] = '\t' || s.[!n - 1] = '\r') do decr n done;
  String.sub s 0 !n

let lstrip s =
  let i = ref 0 in
  while !i < String.length s && (s.[!i] = ' ' || s.[!i] = '\t') do incr i done;
  String.sub s !i (String.length s - !i)

let lines_of (src : string) : line list =
  String.split_on_char '\n' src
  |> List.mapi (fun i raw -> (i + 1, rstrip (strip_comment raw)))
  |> List.filter_map (fun (no, text) ->
         if String.trim text = "" then None
         else
           let indent = String.length text - String.length (lstrip text) in
           if String.contains (String.sub text 0 indent) '\t' then
             fail "found character that cannot start any token at line %d column %d, while scanning for the next token" no
               (String.index text '\t' + 1);
           Some { no; indent; text = lstrip text })

let unsupported_start c =
  match c with
  | '&' | '*' | '!' | '|' | '>' | '%' | '@' | '`' -> true
  | _ -> false

(* ---- quoted scalars ---------------------------------------------------- *)

(* Parse a quoted scalar starting at [i]; returns the value and the index
   after the closing quote. *)
let quoted (s : string) (i : int) (no : int) : string * int =
  let q = s.[i] in
  let b = Buffer.create 16 in
  let n = String.length s in
  let rec go j =
    if j >= n then fail "found unexpected end of stream while scanning a quoted scalar at line %d" no
    else
      let c = s.[j] in
      if q = '\'' then
        if c = '\'' then
          if j + 1 < n && s.[j + 1] = '\'' then (Buffer.add_char b '\''; go (j + 2)) else j + 1
        else (Buffer.add_char b c; go (j + 1))
      else if c = '"' then j + 1
      else if c = '\\' then begin
        if j + 1 >= n then fail "unterminated escape at line %d" no;
        let e = s.[j + 1] in
        let hexn k =
          if j + 2 + k > n then fail "invalid escape at line %d" no;
          match int_of_string_opt ("0x" ^ String.sub s (j + 2) k) with
          | Some v when Utf8.is_valid_scalar v -> Utf8.encode_cp b v; go (j + 2 + k)
          | _ -> fail "invalid escape at line %d" no
        in
        match e with
        | 'n' -> Buffer.add_char b '\n'; go (j + 2)
        | 't' -> Buffer.add_char b '\t'; go (j + 2)
        | 'r' -> Buffer.add_char b '\r'; go (j + 2)
        | '0' -> Buffer.add_char b '\000'; go (j + 2)
        | '"' | '\\' | '/' | ' ' -> Buffer.add_char b e; go (j + 2)
        | 'x' -> hexn 2
        | 'u' -> hexn 4
        | 'U' -> hexn 8
        | _ -> fail "found unknown escape character while parsing a quoted scalar at line %d" no
      end
      else (Buffer.add_char b c; go (j + 1))
  in
  let stop = go (i + 1) in
  (Buffer.contents b, stop)

(* ---- flow collections -------------------------------------------------- *)

let rec flow_value ?(base = 0) (s : string) (i : int) (no : int) : node * int =
  let pos j v = at no (base + j + 1) v in
  let flow_value = flow_value ~base in
  let n = String.length s in
  let rec skip j = if j < n && (s.[j] = ' ' || s.[j] = '\t') then skip (j + 1) else j in
  let i = skip i in
  if i >= n then fail "did not find expected node content at line %d" no
  else
    match s.[i] with
    | '[' ->
        let rec items acc j =
          let j = skip j in
          if j < n && s.[j] = ']' then (pos i (Seq (List.rev acc)), j + 1)
          else
            let v, j = flow_value s j no in
            let j = skip j in
            if j < n && s.[j] = ',' then items (v :: acc) (j + 1)
            else if j < n && s.[j] = ']' then (pos i (Seq (List.rev (v :: acc))), j + 1)
            else fail "did not find expected ',' or ']' at line %d" no
        in
        items [] (i + 1)
    | '{' ->
        let rec entries acc j =
          let j = skip j in
          if j < n && s.[j] = '}' then (pos i (Map (List.rev acc)), j + 1)
          else
            let k, j = flow_value s j no in
            let key = match k.v with Scalar (k, _) -> k | _ -> fail "unsupported complex mapping key at line %d" no in
            let j = skip j in
            if not (j < n && s.[j] = ':') then fail "did not find expected ':' at line %d" no;
            let v, j = flow_value s (j + 1) no in
            let acc = (key, v) :: acc in
            let j = skip j in
            if j < n && s.[j] = ',' then entries acc (j + 1)
            else if j < n && s.[j] = '}' then (pos i (Map (List.rev acc)), j + 1)
            else fail "did not find expected ',' or '}' at line %d" no
        in
        entries [] (i + 1)
    | '"' | '\'' ->
        let v, j = quoted s i no in
        (pos i (Scalar (v, Quoted)), j)
    | c when unsupported_start c -> fail "unsupported YAML feature '%c' at line %d" c no
    | _ ->
        let j = ref i in
        while
          !j < n
          && (not (String.contains ",]}" s.[!j]))
          && not (s.[!j] = ':' && (!j + 1 >= n || String.contains " ,]}" s.[!j + 1]))
        do incr j done;
        (pos i (Scalar (String.trim (String.sub s i (!j - i)), Plain)), !j)

(* ---- block structure --------------------------------------------------- *)

(* Index of the `: ` (or trailing `:`) that ends a mapping key, outside
   quotes; None when the line is not a mapping entry. *)
let key_split (s : string) : int option =
  let n = String.length s in
  let rec go i quote =
    if i >= n then None
    else
      match (quote, s.[i]) with
      | Some '"', '\\' -> go (i + 2) quote
      | Some q, c when c = q -> go (i + 1) None
      | Some _, _ -> go (i + 1) quote
      | None, (('"' | '\'') as q) when i = 0 -> go (i + 1) (Some q)
      | None, ('[' | '{') when i = 0 -> None
      | None, ':' when i + 1 = n || s.[i + 1] = ' ' -> Some i
      | None, _ -> go (i + 1) None
  in
  go 0 None

let is_seq_item text = text = "-" || (String.length text >= 2 && text.[0] = '-' && text.[1] = ' ')

let parse_key raw no =
  let raw = String.trim raw in
  if raw = "" then fail "empty mapping key at line %d" no
  else if raw.[0] = '"' || raw.[0] = '\'' then begin
    let k, j = quoted raw 0 no in
    if j <> String.length raw then fail "unexpected content after quoted key at line %d" no;
    k
  end
  else if unsupported_start raw.[0] || raw.[0] = '?' then
    fail "unsupported YAML feature '%c' at line %d" raw.[0] no
  else raw

(* An inline value (after `key: ` or `- `). Flow collections may continue
   over following lines; [rest] supplies them. *)
let inline_value (text : string) (no : int) (col : int) (rest : line list ref) : node =
  let c = text.[0] in
  if c = '[' || c = '{' then begin
    (* join continuation lines until the collection closes *)
    let buf = ref text in
    let rec attempt () =
      match flow_value ~base:(col - 1) !buf 0 no with
      | v, j ->
          if String.trim (String.sub !buf j (String.length !buf - j)) <> "" then
            fail "did not find expected <document end> at line %d" no;
          v
      | exception Error _ when !rest <> [] && (let l = List.hd !rest in l.indent > 0) ->
          let l = List.hd !rest in
          rest := List.tl !rest;
          buf := !buf ^ " " ^ l.text;
          attempt ()
    in
    attempt ()
  end
  else if c = '"' || c = '\'' then begin
    let v, j = quoted text 0 no in
    if String.trim (String.sub text j (String.length text - j)) <> "" then
      fail "did not find expected key at line %d" no;
    at no col (Scalar (v, Quoted))
  end
  else if unsupported_start c then fail "unsupported YAML feature '%c' at line %d" c no
  else begin
    if key_split text <> None then fail "mapping values are not allowed in this context at line %d" no;
    at no col (Scalar (text, Plain))
  end

let rec block (rest : line list ref) (indent : int) : node =
  match !rest with
  | [] -> at 0 0 Null_node
  | l :: _ when l.indent < indent -> at l.no (l.indent + 1) Null_node
  | l :: _ when is_seq_item l.text -> sequence rest l.indent
  | l :: _ when key_split l.text <> None -> mapping rest l.indent
  | l :: tl ->
      rest := tl;
      inline_value l.text l.no (l.indent + 1) rest

and sequence rest indent =
  let first = match !rest with l :: _ -> (l.no, l.indent + 1) | [] -> (0, 0) in
  let items = ref [] in
  let continue = ref true in
  while !continue do
    match !rest with
    | l :: tl when l.indent = indent && is_seq_item l.text ->
        let body = if l.text = "-" then "" else String.sub l.text 2 (String.length l.text - 2) in
        let body' = lstrip body in
        if body' = "" then begin
          rest := tl;
          let b = block rest (indent + 1) in
          items := (if b.v = Null_node then { b with line = l.no; col = indent + 1 } else b) :: !items
        end
        else begin
          (* re-enter the item's content as a virtual line at its column *)
          let col = indent + 2 + (String.length body - String.length body') in
          rest := { l with indent = col; text = body' } :: tl;
          items := block rest col :: !items
        end
    | l :: _ when l.indent > indent -> fail "did not find expected '-' indicator at line %d" l.no
    | _ -> continue := false
  done;
  at (fst first) (snd first) (Seq (List.rev !items))

and mapping rest indent =
  let first = match !rest with l :: _ -> (l.no, l.indent + 1) | [] -> (0, 0) in
  let entries = ref [] in
  let continue = ref true in
  while !continue do
    match !rest with
    | l :: tl when l.indent = indent && not (is_seq_item l.text) -> (
        match key_split l.text with
        | None -> fail "could not find expected ':' at line %d" l.no
        | Some k ->
            let key = parse_key (String.sub l.text 0 k) l.no in
            let after = String.sub l.text (k + 1) (String.length l.text - k - 1) in
            let value_text = String.trim after in
            let value_col = l.indent + k + 2 + (String.length after - String.length (lstrip after)) in
            rest := tl;
            let v =
              if value_text <> "" then inline_value value_text l.no value_col rest
              else
                match !rest with
                | n :: _ when n.indent > indent -> block rest (indent + 1)
                | n :: _ when n.indent = indent && is_seq_item n.text -> sequence rest indent
                | _ -> at l.no (l.indent + 1) Null_node
            in
            entries := (key, v) :: !entries)
    | l :: _ when l.indent > indent -> fail "mapping values are not allowed in this context at line %d" l.no
    | _ -> continue := false
  done;
  at (fst first) (snd first) (Map (List.rev !entries))

let parse (src : string) : (node, string) result =
  match
    let lines = lines_of src in
    let lines =
      match lines with
      | { text = "---"; indent = 0; _ } :: tl -> tl
      | l -> l
    in
    if List.exists (fun l -> l.indent = 0 && (l.text = "---" || l.text = "...")) lines then
      fail "deserializing from YAML containing more than one document is not supported";
    let rest = ref lines in
    let root = block rest 0 in
    (match !rest with [] -> () | l :: _ -> fail "did not find expected <document end> at line %d" l.no);
    (* A document with no content: serde_norway reports against the end of
       the input, so the empty root carries that position. *)
    if root.v = Null_node && lines = [] then begin
      let line = ref 1 and col = ref 1 in
      String.iter (fun c -> if c = '\n' then (incr line; col := 1) else incr col) src;
      { root with line = !line; col = !col }
    end
    else root
  with
  | node -> Ok node
  | exception Error msg -> Error msg
