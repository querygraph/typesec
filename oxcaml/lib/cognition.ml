(* Governed cognition wire semantics (`typesec_core::cognition`): the
   authoritative memory effect of one evaluated decision. The serde wire form
   is snake_case and closed: any other string is an error. *)

type t = Mutated | No_change

let to_wire = function Mutated -> "mutated" | No_change -> "no_change"

let of_wire = function
  | "mutated" -> Ok Mutated
  | "no_change" -> Ok No_change
  | other -> Error (Printf.sprintf "unknown variant `%s`, expected `mutated` or `no_change`" other)

let to_json e = Json.String (to_wire e)

let of_json = function
  | Json.String s -> of_wire s
  | other -> Error ("invalid type: " ^ Json.to_string other ^ ", expected a cognition effect string")
