(* `GovernedSourceScope`: the opaque canonical identity of one externally
   governed source scope, a lowercase `sha256:` digest. Abstract in the
   facade, so the only constructor validates. *)

let is_canonical_sha256 (value : string) =
  match Typesec.Utf8.strip_prefix ~prefix:"sha256:" value with
  | Some hex -> String.length hex = 64 && String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) hex
  | None -> false

type t = string
type error = Invalid_scope

let error_to_string Invalid_scope = "invalid governed source scope"
let of_digest (value : string) : (t, error) result = if is_canonical_sha256 value then Ok value else Error Invalid_scope
let to_string (t : t) : string = t
let equal (a : t) (b : t) = String.equal a b
