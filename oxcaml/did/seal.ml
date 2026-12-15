let ( let* ) = Result.bind

let seal_with ~now ~nonce ~id ~message_type ~from ~to_ body typedid plaintext (resolver : Document.resolver)
    (keys : Keystore.t) =
  let* recipient_document = resolver.resolve to_ in
  let* agreement = Document.key_agreement_key recipient_document in
  let* recipient_public = Document.public_key agreement in
  let* sender_document = resolver.resolve from in
  let* kid = match sender_document.authentication with k :: _ -> Ok k | [] -> Error Did_error.Missing_authentication in
  let* nonce = nonce () in
  let now = now () in
  let envelope =
    {
      Envelope.auth_version = Envelope.auth_v2;
      id;
      message_type;
      from;
      to_ = [ to_ ];
      created_time = now;
      expires_time = Int64.add now Envelope.lifetime_secs;
      body;
      typedid;
      kid;
      nonce = Crypto.hex_encode nonce;
      ciphertext = "";
      signature = "";
    }
  in
  let aad = Envelope.associated_data envelope in
  let* ciphertext = keys.encrypt_for ~sender:from ~recipient_public ~plaintext ~nonce ~aad in
  let envelope = { envelope with ciphertext } in
  let* signature = keys.sign from (Envelope.signing_input_from_header envelope aad) in
  Ok { envelope with signature }

let seal = seal_with ~now:Crypto.unix_time ~nonce:Crypto.random_nonce

let prompt id ~from ~to_ body plaintext resolver keys =
  seal ~id ~message_type:Envelope.prompt_message_type ~from ~to_ body None plaintext resolver keys

let typedid id ~from ~to_ body conversation plaintext resolver keys =
  seal ~id ~message_type:Envelope.typedid_message_type ~from ~to_ body (Some conversation) plaintext resolver keys

type reply_binding = { prompt_body : Message.body; prompt_ref : Message.reference }

let binding_for_prompt p = { prompt_body = Gateway.prompt_body p; prompt_ref = Gateway.prompt_ref p }
let reply_body p = { (Gateway.prompt_body p) with reply_to = Some (Gateway.prompt_ref p) }

let reply reply_did ~from ~to_ binding plaintext resolver keys =
  seal ~id:(Did.as_str reply_did) ~message_type:Envelope.reply_message_type ~from ~to_
    { binding.prompt_body with reply_to = Some binding.prompt_ref }
    None plaintext resolver keys

let typedid_reply id ~from ~to_ request plaintext resolver keys =
  let body = { (Gateway.body request) with reply_to = Some (Gateway.message_ref request) } in
  let c = Gateway.conversation request in
  typedid id ~from ~to_ body { c with mode = Typedid.Request_reply } plaintext resolver keys

module Testing = struct
  let seal_at ~now ~nonce ~id ~message_type ~from ~to_ body typedid plaintext resolver keys =
    if String.length nonce <> 12 then Error Did_error.Invalid_nonce
    else
      seal_with ~now:(fun () -> now) ~nonce:(fun () -> Ok nonce) ~id ~message_type ~from ~to_ body typedid plaintext
        resolver keys
end
