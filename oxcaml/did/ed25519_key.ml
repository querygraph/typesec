module Ed25519 = Typesec_crypto.Ed25519
module X25519 = Typesec_crypto.X25519

type t = { signing : Ed25519.secret_key; agreement : X25519.secret }

let of_seeds signing agreement =
  { signing = Option.get (Ed25519.secret_key_of_seed signing); agreement = Option.get (X25519.secret_of_bytes agreement) }

let generate () =
  match (Typesec_crypto.Random.bytes 32, Typesec_crypto.Random.bytes 32) with
  | Ok s, Ok a -> Ok (of_seeds s a)
  | Error e, _ | _, Error e -> Error (Did_error.Key_gen e)

let from_seed seed =
  of_seeds
    (Crypto.sha256_tagged "typesec-ed25519-signing" seed)
    (Crypto.sha256_tagged "typesec-x25519-agreement" seed)

let signing_public t = Ed25519.public_key_bytes t.signing
let agreement_public t = X25519.public_of_secret t.agreement

let document t did =
  Document.with_signing_and_agreement_keys did ~signing_public:(signing_public t)
    ~agreement_public:(agreement_public t)

let to_string t =
  Printf.sprintf "Ed25519DidKey { signing_public: %S, agreement_public: %S, .. }"
    (Crypto.hex_encode (signing_public t))
    (Crypto.hex_encode (agreement_public t))

let sign t msg = Ed25519.sign t.signing msg
let shared_secret t peer = X25519.diffie_hellman t.agreement peer
