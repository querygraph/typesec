module Ed25519 = Typesec_crypto.Ed25519
module Aead = Typesec_crypto.Chacha20poly1305
module SMap = Map.Make (String)
module SSet = Set.Make (String)

type record = { version : Int64.t; key : Ed25519_key.t; retired : bool }
type state = { keys : record list SMap.t; retired_methods : SSet.t }
type t = state ref

let create () = ref { keys = SMap.empty; retired_methods = SSet.empty }
let copy t = ref !t

let with_key did key t =
  t := { !t with keys = SMap.add (Did.as_str did) [ { version = 1L; key; retired = false } ] !t.keys };
  t

let missing did = Error (Did_error.Missing_private_key (Did.as_str did))
let records t did = SMap.find_opt (Did.as_str did) !t.keys

let active_record t did =
  let best =
    Option.bind (records t did) (fun rs ->
        List.fold_left
          (fun acc r -> if r.retired then acc else match acc with Some b when Int64.compare b.version r.version >= 0 -> acc | _ -> Some r)
          None rs)
  in
  match best with Some r -> Ok r | None -> missing did

let active_key_version t did = Result.map (fun r -> r.version) (active_record t did)

let signing_method_id did v =
  if v = 1L then Did.as_str did ^ "#key-1" else Printf.sprintf "%s#key-signing-v%Lu" (Did.as_str did) v

let agreement_method_id did v =
  if v = 1L then Did.as_str did ^ "#key-2" else Printf.sprintf "%s#key-agreement-v%Lu" (Did.as_str did) v

let rotate_key t did key =
  match records t did with
  | None -> missing did
  | Some rs ->
      let next = Int64.add (List.fold_left (fun m r -> if Int64.compare r.version m > 0 then r.version else m) 0L rs) 1L in
      t := { !t with keys = SMap.add (Did.as_str did) (rs @ [ { version = next; key; retired = false } ]) !t.keys };
      Ok next

let retire_key t did version =
  match active_key_version t did with
  | Error e -> Error e
  | Ok active when Int64.equal active version ->
      Error (Did_error.Cannot_retire_active_key { did = Did.as_str did; version })
  | Ok _ -> (
      match records t did with
      | None -> missing did
      | Some rs ->
          if not (List.exists (fun r -> Int64.equal r.version version) rs) then
            Error (Did_error.Missing_key_version { did = Did.as_str did; version })
          else begin
            let rs = List.map (fun r -> if Int64.equal r.version version then { r with retired = true } else r) rs in
            t :=
              {
                keys = SMap.add (Did.as_str did) rs !t.keys;
                retired_methods =
                  SSet.add (signing_method_id did version)
                    (SSet.add (agreement_method_id did version) !t.retired_methods);
              };
            Ok ()
          end)

let document t did =
  match (records t did, active_key_version t did) with
  | None, _ -> missing did
  | _, Error e -> Error e
  | Some rs, Ok active ->
      let methods = ref [] and auth = ref [] and agree = ref [] in
      List.iter
        (fun r ->
          if not r.retired then begin
            let status = if Int64.equal r.version active then "active" else "previous" in
            let sid = signing_method_id did r.version and aid = agreement_method_id did r.version in
            let vm id method_type public =
              {
                Document.id;
                method_type;
                controller = did;
                public_key_hex = Crypto.hex_encode public;
                key_version = Some r.version;
                key_status = Some status;
              }
            in
            methods :=
              vm aid "X25519KeyAgreementKey2020" (Ed25519_key.agreement_public r.key)
              :: vm sid "Ed25519VerificationKey2020" (Ed25519_key.signing_public r.key)
              :: !methods;
            if Int64.equal r.version active then begin
              auth := sid :: !auth;
              agree := aid :: !agree
            end
            else begin
              auth := !auth @ [ sid ];
              agree := !agree @ [ aid ]
            end
          end)
        rs;
      Ok
        {
          Document.doc_id = did;
          verification_method = List.rev !methods;
          authentication = !auth;
          key_agreement = !agree;
          service = [];
        }

let aead_key shared = Crypto.sha256_tagged "typesec-did-aead" shared
let x25519_len_error = Error (Did_error.Invalid_key "x25519 public key must be 32 bytes")
let ( let* ) = Result.bind

let sign t signer message =
  let* r = active_record t signer in
  Ok (Crypto.hex_encode (Ed25519_key.sign r.key message))

let verify t (m : Document.verification_method) message signature =
  if SSet.mem m.id !t.retired_methods then Error (Did_error.Retired_key m.id)
  else
    let* public = Document.public_key m in
    if String.length public <> 32 then Error (Did_error.Invalid_key "ed25519 public key must be 32 bytes")
    else
      let* verifying = Result.map_error (fun e -> Did_error.Invalid_key e) (Ed25519.public_key_of_bytes public) in
      let* sig_bytes = Crypto.hex_decode signature in
      if String.length sig_bytes <> 64 then Error Did_error.Invalid_signature
      else if Ed25519.verify verifying ~msg:message ~signature:sig_bytes then Ok ()
      else Error Did_error.Invalid_signature

let encrypt_for t ~sender ~recipient_public ~plaintext ~nonce ~aad =
  let* r = active_record t sender in
  if String.length recipient_public <> 32 then x25519_len_error
  else
    let shared = Option.get (Ed25519_key.shared_secret r.key recipient_public) in
    if String.length nonce <> 12 then Error Did_error.Invalid_nonce
    else Ok (Crypto.hex_encode (Aead.encrypt ~key:(aead_key shared) ~nonce ~aad plaintext))

let decrypt_for t ~recipient ~sender_public ~nonce ~ciphertext_hex ~aad =
  if String.length sender_public <> 32 then x25519_len_error
  else if String.length nonce <> 12 then Error Did_error.Invalid_nonce
  else
    let* ciphertext = Crypto.hex_decode ciphertext_hex in
    match records t recipient with
    | None -> missing recipient
    | Some rs -> (
        let try_record r =
          if r.retired then None
          else
            let shared = Option.get (Ed25519_key.shared_secret r.key sender_public) in
            Aead.decrypt ~key:(aead_key shared) ~nonce ~aad ciphertext
        in
        match List.find_map try_record rs with Some p -> Ok p | None -> Error Did_error.Decryption_failed)

let as_key_store t =
  {
    Keystore.sign = sign t;
    verify = verify t;
    encrypt_for = encrypt_for t;
    decrypt_for = decrypt_for t;
  }
