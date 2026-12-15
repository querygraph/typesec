module SV = Typesec.Secure_value
module Resource = Typesec.Resource

type resource = Resource.generic Resource.t
type 'a protected = (SV.sensitive, 'a, Resource.generic) SV.t

type verified_prompt = {
  p_subject : Did.t;
  p_ref : Message.reference;
  p_body : Message.body;
  p_resource : resource;
  p_prompt : string protected;
  p_expires : Int64.t;
}

let prompt_subject p = p.p_subject
let prompt_ref p = p.p_ref
let prompt_body p = p.p_body
let prompt_resource p = p.p_resource
let prompt p = p.p_prompt
let prompt_expires_at p = p.p_expires

type verified_message = {
  m_subject : Did.t;
  m_ref : Message.reference;
  m_body : Message.body;
  m_conversation : Typedid.conversation;
  m_resource : resource;
  m_payload : string protected;
  m_expires : Int64.t;
}

let subject m = m.m_subject
let message_ref m = m.m_ref
let body m = m.m_body
let conversation m = m.m_conversation
let resource m = m.m_resource
let payload m = m.m_payload
let effective_expires_at m = m.m_expires

type attestation = {
  a_subject : Did.t;
  envelope_id : string;
  envelope_digest : string;
  a_action : string;
  a_resource : string;
  a_privacy : string;
  a_claims : (string * string) list;
  conversation_id : string;
  protocol : string;
  mode : Typedid.mode;
  profile : string;
  expires_at : Int64.t option;
}

let attestation m =
  {
    a_subject = m.m_subject;
    envelope_id = m.m_ref.ref_id;
    envelope_digest = m.m_ref.digest;
    a_action = m.m_body.action;
    a_resource = m.m_body.resource;
    a_privacy = m.m_body.privacy;
    a_claims = m.m_body.claims;
    conversation_id = m.m_conversation.conversation_id;
    protocol = m.m_conversation.protocol;
    mode = m.m_conversation.mode;
    profile = m.m_conversation.profile;
    expires_at = Some m.m_expires;
  }

let attestation_to_json a =
  let module Ser = Typesec_serde.Serde_ser in
  let s v = Some (Ser.str v) in
  Ser.obj
    [
      ("subject", s (Did.as_str a.a_subject));
      ("envelope_id", s a.envelope_id);
      ("envelope_digest", s a.envelope_digest);
      ("action", s a.a_action);
      ("resource", s a.a_resource);
      ("privacy", s a.a_privacy);
      ("claims", if a.a_claims = [] then None else Some (Ser.string_map a.a_claims));
      ("conversation_id", s a.conversation_id);
      ("protocol", s a.protocol);
      ("mode", Some (Typedid.mode_to_json a.mode));
      ("profile", s a.profile);
      ("expires_at", Option.map Ser.u64 a.expires_at);
    ]

module Context = struct
  type t = verified_message

  let subject = subject
  let claims m = m.m_body.claims
  let claim m name = Message.claim name m.m_body
  let purpose m = claim m "purpose"
  let request_digest m = m.m_ref.digest
  let action m = m.m_body.action
  let resource m = m.m_body.resource
  let privacy m = m.m_body.privacy
  let effective_expires_at = effective_expires_at
  let attestation = attestation
end

let verified_context m = m

(* ---- opening ------------------------------------------------------------ *)

let clock_skew_secs = 300L
let ( let* ) = Result.bind

type did_gateway = { resolver : Document.resolver; keys : Keystore.t; recipient : Did.t; replay : Replay.t }

let did_gateway resolver keys recipient = { resolver; keys; recipient; replay = Replay.in_memory () }
let with_replay_store replay g = { g with replay }

let validate_message_type (e : Envelope.t) expected accepted =
  if List.mem e.message_type accepted then Ok ()
  else Error (Did_error.Unexpected_message_type { expected; actual = e.message_type })

type opened = {
  o_subject : Did.t;
  o_ref : Message.reference;
  o_body : Message.body;
  o_resource : resource;
  o_plaintext : string;
  o_expires : Int64.t;
}

let rec first_decryption g (e : Envelope.t) nonce aad = function
  | [] -> Error Did_error.Decryption_failed
  | m :: rest -> (
      let* sender_public = Document.public_key m in
      match
        g.keys.decrypt_for ~recipient:g.recipient ~sender_public ~nonce ~ciphertext_hex:e.ciphertext ~aad
      with
      | Ok p -> Ok p
      | Error Did_error.Decryption_failed -> first_decryption g e nonce aad rest
      | Error err -> Error err)

let open_bytes g (e : Envelope.t) validate_semantics =
  let* () =
    if e.auth_version = "" then Error Did_error.Missing_envelope_auth_version
    else if e.auth_version <> Envelope.auth_v2 then Error (Did_error.Unsupported_envelope_auth_version e.auth_version)
    else Ok ()
  in
  let* () =
    if List.exists (Did.equal g.recipient) e.to_ then Ok ()
    else Error (Did_error.Wrong_recipient (Did.as_str g.recipient))
  in
  let* () =
    if Crypto.is_canonical_hex e.signature && Crypto.is_canonical_hex e.nonce && Crypto.is_canonical_hex e.ciphertext
    then Ok ()
    else Error Did_error.Invalid_hex
  in
  let* () =
    if Crypto.u64_compare (Crypto.saturating_sub e.expires_time e.created_time) Envelope.lifetime_secs > 0 then
      Error (Did_error.Lifetime_too_long { created = e.created_time; expires = e.expires_time })
    else Ok ()
  in
  let now = Crypto.unix_time () in
  let expires = Envelope.effective_expires_at e in
  let* () = if Crypto.u64_compare expires now <= 0 then Error Did_error.Expired else Ok () in
  let* () =
    if Crypto.u64_compare e.created_time (Crypto.saturating_add now clock_skew_secs) > 0 then
      Error (Did_error.Not_yet_valid { created = e.created_time; now })
    else Ok ()
  in
  let* sender_document = g.resolver.resolve e.from in
  let* sender_key = Document.authentication_key sender_document e.kid in
  let aad = Envelope.associated_data e in
  let* () = g.keys.verify sender_key (Envelope.signing_input_from_header e aad) e.signature in
  (* The message type is meaningful only once authenticated; reject
     cross-protocol envelopes before key agreement or replay consumption. *)
  let* semantics = validate_semantics e in
  let* agreement_keys = Document.key_agreement_keys sender_document in
  let* nonce = Crypto.hex_decode e.nonce in
  let* plaintext = first_decryption g e nonce aad agreement_keys in
  (* Claim replay only after the ciphertext decrypted: a validly signed but
     undecryptable envelope must not poison a later delivery. *)
  let* claimed =
    Result.map_error (fun m -> Did_error.Replay_store m) (g.replay.claim ~key:e.signature ~expires_at:expires ~now)
  in
  if not claimed then Error (Did_error.Replayed e.id)
  else
    Ok
      ( {
          o_subject = e.from;
          o_ref = Envelope.reference e;
          o_body = e.body;
          o_resource = Resource.generic ~id:e.body.resource ~kind:"did-prompt";
          o_plaintext = plaintext;
          o_expires = expires;
        },
        semantics )

let open_prompt g e =
  let* o, () =
    open_bytes g e (fun e ->
        validate_message_type e "prompt or reply" [ Envelope.prompt_message_type; Envelope.reply_message_type ])
  in
  if not (String.is_valid_utf_8 o.o_plaintext) then Error Did_error.Invalid_utf8
  else
    Ok
      {
        p_subject = o.o_subject;
        p_ref = o.o_ref;
        p_body = o.o_body;
        p_resource = o.o_resource;
        p_prompt = SV.protect SV.sensitive o.o_plaintext o.o_resource;
        p_expires = o.o_expires;
      }

type typedid_gateway = { inner : did_gateway; profiles : Typedid.profile list option }

let typedid_gateway resolver keys recipient = { inner = did_gateway resolver keys recipient; profiles = None }
let typedid_with_replay_store replay g = { g with inner = with_replay_store replay g.inner }
let with_profiles profiles g = { g with profiles = Some profiles }

(* Receiver-side profile obligations; the payload cap applies after
   decryption. *)
let enforce_profile profiles (e : Envelope.t) (c : Typedid.conversation) =
  match List.find_opt (fun (p : Typedid.profile) -> p.id = c.profile) profiles with
  | None -> Error (Did_error.Profile_not_offered c.profile)
  | Some p ->
      if not (List.mem c.mode p.modes && List.mem c.protocol p.transport_bindings) then
        Error (Did_error.Profile_not_offered (Printf.sprintf "%s over %s" c.profile c.protocol))
      else if not (List.mem e.body.action p.policy_actions) then Error (Did_error.Action_not_negotiated e.body.action)
      else
        match List.find_opt (fun claim -> not (List.mem_assoc claim e.body.claims)) p.required_claims with
        | Some claim -> Error (Did_error.Missing_required_claim claim)
        | None -> Ok p.max_payload_bytes

let open_message g e =
  let* o, (conversation, max_payload) =
    open_bytes g.inner e (fun e ->
        let* () = validate_message_type e "TypeDID" [ Envelope.typedid_message_type ] in
        let* conversation = Option.to_result ~none:Did_error.Missing_typedid_metadata e.typedid in
        let* max_payload =
          match g.profiles with Some ps -> enforce_profile ps e conversation | None -> Ok None
        in
        Ok (conversation, max_payload))
  in
  match max_payload with
  | Some max when String.length o.o_plaintext > max ->
      Error (Did_error.Payload_too_large { size = String.length o.o_plaintext; max })
  | _ ->
      Ok
        {
          m_subject = o.o_subject;
          m_ref = o.o_ref;
          m_body = o.o_body;
          m_conversation = conversation;
          m_resource = o.o_resource;
          m_payload = SV.protect SV.sensitive o.o_plaintext o.o_resource;
          m_expires = o.o_expires;
        }
