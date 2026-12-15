(* Reading `key = "value", ...` attribute payloads, the OCaml spelling of
   Rust's `#[attr(key = "value", ...)]` nested meta. *)

open Ppxlib

type item =
  | Key_value of { key : string; key_loc : location; value : (string * location) option; item_loc : location }
      (** [value] is [None] when the right-hand side is not a string literal *)
  | Bare_key of { key : string; key_loc : location }
  | Other of location

let item (e : expression) : item =
  match e.pexp_desc with
  | Pexp_apply ({ pexp_desc = Pexp_ident { txt = Lident "="; _ }; _ }, [ (Nolabel, lhs); (Nolabel, rhs) ]) -> (
      let key, key_loc =
        match lhs.pexp_desc with Pexp_ident { txt = Lident k; loc } -> (k, loc) | _ -> ("", lhs.pexp_loc)
      in
      match rhs.pexp_desc with
      | Pexp_constant (Pconst_string (s, sloc, _)) -> Key_value { key; key_loc; value = Some (s, sloc); item_loc = e.pexp_loc }
      | _ -> Key_value { key; key_loc; value = None; item_loc = e.pexp_loc })
  | Pexp_ident { txt = Lident key; loc } -> Bare_key { key; key_loc = loc }
  | _ -> Other e.pexp_loc

(* The items of a payload: nothing, one item, or a tuple of items. *)
let items (payload : payload) ~(loc : location) : item list =
  match payload with
  | PStr [] -> []
  | PStr [ { pstr_desc = Pstr_eval (e, _); _ } ] -> (
      match e.pexp_desc with Pexp_tuple es -> List.map (fun (_, e) -> item e) es | _ -> [ item e ])
  | _ -> Location.raise_errorf ~loc "expected `key = \"value\"` items separated by commas"
