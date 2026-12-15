module Ed25519 = Typesec_crypto.Ed25519
module B64 = Typesec_crypto.Base64

type t = { key : Ed25519.secret_key }

let create key = { key }
let of_seed seed = Option.map create (Ed25519.secret_key_of_seed seed)
let verifying_key t = Ed25519.public_key t.key

let issue_claims t claims =
  let signature = Ed25519.sign t.key claims in
  B64.encode B64.url_safe_no_pad claims ^ "." ^ B64.encode B64.url_safe_no_pad signature

let issue t receipt = issue_claims t (Decision.to_json receipt)

let issue_cognition t receipt ~now =
  Result.map
    (fun () -> issue_claims t (Cognition.to_json receipt))
    (Receipt_error.validate_window ~issued_at:(Cognition.issued_at receipt)
       ~expires_at:(Cognition.expires_at receipt) ~now)

let issue_semantic t receipt = issue_claims t (Semantic.to_json receipt)
