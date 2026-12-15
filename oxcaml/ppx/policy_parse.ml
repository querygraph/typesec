(* The `role Name [extends Parent] { can [perms] on ["globs"]; }` grammar
   of typesec-macro/src/policy_dsl.rs over Rust token trees, with syn's
   error messages. *)

open Policy_lexer

type ident = { id : string; a : int; b : int }
type role_def = { name : ident; parent : ident option; perms : ident list; resources : (string * int * int) list }

(* A cursor: the remaining trees of one group, and where that group ends
   (where "unexpected end of input" is reported). *)
type cursor = { mutable rest : tree list; stop : int }

let fail_at t fmt = let a, b = span t in err a b fmt
let fail_end c expected = err (max 0 (c.stop - 1)) c.stop "unexpected end of input, expected %s" expected

let ident c =
  match c.rest with
  | Ident (s, a, b) :: tl -> c.rest <- tl; { id = s; a; b }
  | t :: _ -> fail_at t "expected identifier"
  | [] -> fail_end c "identifier"

let group c delim what =
  match c.rest with
  | Group (d, inner, a, b) :: tl when d = delim -> c.rest <- tl; ignore a; { rest = inner; stop = b - 1 }
  | t :: _ -> fail_at t "expected %s" what
  | [] -> fail_end c what

(* `Punctuated::parse_terminated`: items separated by commas, trailing
   comma allowed. *)
let terminated c item =
  let rec go acc =
    if c.rest = [] then List.rev acc
    else
      let x = item c in
      match c.rest with
      | [] -> List.rev (x :: acc)
      | Punct (',', _, _) :: tl -> c.rest <- tl; go (x :: acc)
      | t :: _ -> fail_at t "expected `,`"
  in
  go []

let str_lit c =
  match c.rest with
  | Str (s, a, b) :: tl -> c.rest <- tl; (s, a, b)
  | t :: _ -> fail_at t "expected string literal"
  | [] -> fail_end c "string literal"

let keyword c kw msg = let k = ident c in if k.id <> kw then err k.a k.b "%s" msg

let parse (trees : tree list) ~(stop : int) : role_def list =
  let c = { rest = trees; stop } in
  let rec roles acc =
    if c.rest = [] then List.rev acc
    else begin
      keyword c "role" "expected `role`";
      let name = ident c in
      let parent =
        match c.rest with
        | Ident _ :: _ ->
            let ext = ident c in
            if ext.id <> "extends" then err ext.a ext.b "expected `extends` or `{`";
            Some (ident c)
        | _ -> None
      in
      let body = group c '{' "curly braces" in
      keyword body "can" "expected `can`";
      let perms = terminated (group body '[' "square brackets") ident in
      keyword body "on" "expected `on`";
      let resources = terminated (group body '[' "square brackets") str_lit in
      (match body.rest with Punct (';', _, _) :: tl -> body.rest <- tl | _ -> ());
      (* syn rejects whatever a braced group leaves unparsed *)
      (match body.rest with t :: _ -> fail_at t "unexpected token, expected `}`" | [] -> ());
      roles ({ name; parent; perms; resources } :: acc)
    end
  in
  roles []
