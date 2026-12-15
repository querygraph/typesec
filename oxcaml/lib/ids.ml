module type S = sig
  type t = private string

  val of_string : string -> t
  val as_str : t -> string
  val equal : t -> t -> bool
  val compare : t -> t -> int
  val to_string : t -> string
  val debug : t -> string
end

module Make (N : sig
  val name : string
end) : S = struct
  type t = string

  let of_string s = s
  let as_str s = s
  let equal = String.equal
  let compare = String.compare
  let to_string s = s
  let debug s = Printf.sprintf "%s(%S)" N.name s
end

module Subject_id = Make (struct let name = "SubjectId" end)
module Resource_id = Make (struct let name = "ResourceId" end)
