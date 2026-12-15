type t = string

let parse value =
  match String.split_on_char ':' value with
  | "did" :: meth :: _ :: _ when meth <> "" -> Ok value
  | _ -> Error (Did_error.Invalid_did value)

let key public_key = "did:key:z" ^ Crypto.hex_encode public_key

let web host =
  let host = Typesec.Utf8.trim host in
  if host = "" || String.contains host '/' then Error (Did_error.Invalid_did ("did:web:" ^ host))
  else Ok ("did:web:" ^ host)

let as_str t = t
let equal = String.equal
let compare = String.compare

let decode r =
  match parse (Typesec_serde.Serde_de.string r) with
  | Ok d -> d
  | Error e -> raise (Typesec_serde.Serde_de.Deferred (Did_error.to_string e))
