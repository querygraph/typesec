(* Runtime sensitivity labels and their bridge to the type-level lattice
   (`label.rs`). A record carries a runtime [t]; recall is typed by a
   [clearance] witness whose phantom parameter is one of core's sealed
   [Secure_value] label types, so recalls at different ceilings have
   different types. *)

type t = Verified.level = Public | Internal | Sensitive | Secret

let le a b = fst (Verified.labels a b)
let compare a b = if a = b then 0 else if le a b then -1 else 1
let name = function Public -> "public" | Internal -> "internal" | Sensitive -> "sensitive" | Secret -> "secret"
let default = Internal

(* Exact parse; [None] for anything else. Use for clearance ceilings. *)
let parse = function
  | "public" -> Some Public
  | "internal" -> Some Internal
  | "sensitive" -> Some Sensitive
  | "secret" -> Some Secret
  | _ -> None

(* Parse a *record* label: unknown names fail closed to [Secret]. *)
let from_name = function "public" -> Public | "internal" -> Internal | "sensitive" -> Sensitive | _ -> Secret

let join a b = snd (Verified.labels a b)
let min a b = if le a b then a else b

(* The [Clearance] trait: only the four sealed privacy levels have one. *)
type 'l clearance = t

let public : Typesec.Secure_value.public clearance = Public
let internal : Typesec.Secure_value.internal clearance = Internal
let sensitive : Typesec.Secure_value.sensitive clearance = Sensitive
let secret : Typesec.Secure_value.secret clearance = Secret
let ceiling (c : 'l clearance) : t = c

let to_json l = Typesec.Json.String (name l)
