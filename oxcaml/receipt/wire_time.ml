(* chrono's serde visitor for DateTime<Utc>: a string parsed by FromStr; a
   parse failure is a custom error positioned after the string. *)
module De = Typesec_serde.Serde_de

let decode r =
  let s = De.string_as "an RFC 3339 formatted date and time string" r in
  match Time.parse s with Ok t -> t | Error m -> De.fail r m
