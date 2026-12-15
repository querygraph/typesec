(* Resource / subject globs: a line-for-line port of the `glob` crate 0.3.4
   that the Rust `typesec_core::glob::GlobPattern` wraps, with TypeSec's match
   options (case-sensitive, `*` / `?` / classes never cross `/`, `**` spans
   whole segments, leading dots unrestricted). Patterns are compiled once at
   policy load; a malformed pattern is a load error with the crate's message. *)

type spec = Single of int | Range of int * int

type token =
  | Char of int
  | Any_char
  | Any_sequence
  | Any_recursive
  | Any_within of spec list
  | Any_except of spec list

type t = Any | Pattern of token array

let slash = Char.code '/'
let is_sep c = c = slash

let error_wildcards = "wildcards are either regular `*` or recursive `**`"
let error_recursive = "recursive wildcards must form a single path component"
let error_range = "invalid range pattern"

exception Syntax of int * string

let parse_specifiers (s : int array) : spec list =
  let n = Array.length s in
  let rec go i acc =
    if i >= n then List.rev acc
    else if i + 3 <= n && s.(i + 1) = Char.code '-' then go (i + 3) (Range (s.(i), s.(i + 2)) :: acc)
    else go (i + 1) (Single s.(i) :: acc)
  in
  go 0 []

let index_from (a : int array) (from : int) (c : int) : int option =
  let n = Array.length a in
  let rec go j = if j >= n then None else if a.(j) = c then Some (j - from) else go (j + 1) in
  go from

let tokenize (pattern : string) : token array =
  let chars = Utf8.decode pattern in
  let n = Array.length chars in
  let tokens = ref [] in
  let push t = tokens := t :: !tokens in
  let i = ref 0 in
  while !i < n do
    let c = chars.(!i) in
    if c = Char.code '?' then (push Any_char; incr i)
    else if c = Char.code '*' then begin
      let old = !i in
      while !i < n && chars.(!i) = Char.code '*' do incr i done;
      let count = !i - old in
      if count > 2 then raise (Syntax (old + 2, error_wildcards))
      else if count = 2 then begin
        if !i = 2 || is_sep chars.(!i - count - 1) then begin
          if !i < n && is_sep chars.(!i) then incr i
          else if !i = n then ()
          else raise (Syntax (!i, error_recursive));
          (* collapse consecutive recursive wildcards *)
          match !tokens with
          | Any_recursive :: _ :: _ -> ()
          | _ -> push Any_recursive
        end
        else raise (Syntax (old - 1, error_recursive))
      end
      else push Any_sequence
    end
    else if c = Char.code '[' then begin
      let handled =
        if !i + 4 <= n && chars.(!i + 1) = Char.code '!' then
          match index_from chars (!i + 3) (Char.code ']') with
          | None -> false
          | Some j ->
              push (Any_except (parse_specifiers (Array.sub chars (!i + 2) (j + 1))));
              i := !i + j + 4;
              true
        else if !i + 3 <= n && chars.(!i + 1) <> Char.code '!' then
          match index_from chars (!i + 2) (Char.code ']') with
          | None -> false
          | Some j ->
              push (Any_within (parse_specifiers (Array.sub chars (!i + 1) (j + 1))));
              i := !i + j + 3;
              true
        else false
      in
      if not handled then raise (Syntax (!i, error_range))
    end
    else (push (Char c); incr i)
  done;
  Array.of_list (List.rev !tokens)

(* `GlobPattern::compile`: the bare `*` is the match-anything fast path. *)
let compile (pattern : string) ~(kind : string) : (t, string) result =
  if pattern = "*" then Ok Any
  else
    match tokenize pattern with
    | tokens -> Ok (Pattern tokens)
    | exception Syntax (pos, msg) ->
        Error
          (Printf.sprintf "invalid %s pattern '%s': Pattern syntax error near position %d: %s" kind
             pattern pos msg)

let in_specifiers specs c =
  List.exists (function Single s -> c = s | Range (a, b) -> c >= a && c <= b) specs

type outcome = Match | Sub_mismatch | Entire_mismatch

let rec matches_from (tokens : token array) (follows_sep : bool) (file : int array) (fi : int)
    (ti : int) : outcome =
  let nt = Array.length tokens and nf = Array.length file in
  let rec step follows_sep fi k =
    if k >= nt then if fi >= nf then Match else Sub_mismatch
    else
      match tokens.(k) with
      | (Any_sequence | Any_recursive) as tok -> (
          match matches_from tokens follows_sep file fi (k + 1) with
          | Sub_mismatch ->
              (* When the loop exhausts the input without a decision, the crate
                 falls through to the remaining tokens on the empty input. *)
              let rec consume follows_sep fi =
                if fi >= nf then step follows_sep nf (k + 1)
                else
                  let c = file.(fi) in
                  let follows_sep = is_sep c in
                  match tok with
                  | Any_recursive when not follows_sep -> consume follows_sep (fi + 1)
                  | Any_sequence when follows_sep -> Sub_mismatch
                  | _ -> (
                      match matches_from tokens follows_sep file (fi + 1) (k + 1) with
                      | Sub_mismatch -> consume follows_sep (fi + 1)
                      | m -> m)
              in
              consume follows_sep fi
          | m -> m)
      | tok ->
          if fi >= nf then Entire_mismatch
          else
            let c = file.(fi) in
            let sep = is_sep c in
            let ok =
              match tok with
              | (Any_char | Any_within _ | Any_except _) when sep -> false
              | Any_char -> true
              | Any_within specs -> in_specifiers specs c
              | Any_except specs -> not (in_specifiers specs c)
              | Char c2 -> c = c2
              | Any_sequence | Any_recursive -> assert false
            in
            if ok then step sep (fi + 1) (k + 1) else Sub_mismatch
  in
  step follows_sep fi ti

let matches (t : t) (value : string) : bool =
  match t with
  | Any -> true
  | Pattern tokens -> matches_from tokens true (Utf8.decode value) 0 0 = Match

let is_glob_pattern (value : string) : bool =
  String.exists (fun c -> c = '*' || c = '?' || c = '[') value
