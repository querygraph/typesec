module De = Typesec_serde.Serde_de
module Ser = Typesec_serde.Serde_ser

let auth_v2 = "typesec.did-envelope-auth.v2"
let header_domain = "typesec.did-envelope-auth.v2/header"
let signature_domain = "typesec.did-envelope-auth.v2/signature"
let reference_domain = "typesec.did-envelope-auth.v2/reference"
let prompt_message_type = "https://typesec.dev/did/message/v1/prompt"
let reply_message_type = "https://typesec.dev/did/message/v1/reply"
let typedid_message_type = "https://typesec.dev/did/message/v1/typedid"
let lifetime_secs = 300L

type t = {
  auth_version : string;
  id : string;
  message_type : string;
  from : Did.t;
  to_ : Did.t list;
  created_time : Int64.t;
  expires_time : Int64.t;
  body : Message.body;
  typedid : Typedid.conversation option;
  kid : string;
  nonce : string;
  ciphertext : string;
  signature : string;
}

(* ---- transcripts --------------------------------------------------------- *)

let u64_be v =
  let b = Bytes.create 8 in
  Bytes.set_int64_be b 0 v;
  Bytes.to_string b

let frame b value =
  Buffer.add_string b (u64_be (Int64.of_int (String.length value)));
  Buffer.add_string b value

let field b name value = frame b name; frame b value
let u64 b name v = field b name (u64_be v)
let boolean b name v = field b name (if v then "\001" else "\000")

let transcript domain write =
  let b = Buffer.create 256 in
  field b "domain" domain;
  write b;
  Buffer.contents b

let associated_data e =
  transcript header_domain (fun b ->
      field b "authVersion" e.auth_version;
      field b "id" e.id;
      field b "messageType" e.message_type;
      field b "from" (Did.as_str e.from);
      u64 b "recipientCount" (Int64.of_int (List.length e.to_));
      List.iter (fun d -> field b "recipient" (Did.as_str d)) e.to_;
      u64 b "createdTime" e.created_time;
      u64 b "expiresTime" e.expires_time;
      field b "action" e.body.action;
      field b "resource" e.body.resource;
      field b "privacy" e.body.privacy;
      u64 b "claimCount" (Int64.of_int (List.length e.body.claims));
      List.iter
        (fun (name, value) ->
          field b "claimName" name;
          field b "claimValue" value)
        e.body.claims;
      boolean b "hasReplyTo" (Option.is_some e.body.reply_to);
      Option.iter
        (fun (r : Message.reference) ->
          field b "replyToId" r.ref_id;
          field b "replyToDigest" r.digest)
        e.body.reply_to;
      boolean b "hasTypeDid" (Option.is_some e.typedid);
      Option.iter
        (fun (c : Typedid.conversation) ->
          field b "conversationId" c.conversation_id;
          field b "deliveryMode" (Typedid.mode_name c.mode);
          field b "profile" c.profile;
          field b "protocol" c.protocol;
          boolean b "hasConversationExpiry" (Option.is_some c.expires_at);
          Option.iter (u64 b "conversationExpiresAt") c.expires_at)
        e.typedid;
      field b "kid" e.kid;
      field b "nonce" e.nonce)

let signing_input_from_header e header =
  transcript signature_domain (fun b ->
      field b "authenticatedHeader" header;
      field b "ciphertext" e.ciphertext)

let signing_input e = signing_input_from_header e (associated_data e)

let reference e =
  let t =
    transcript reference_domain (fun b ->
        field b "signedEnvelope" (signing_input e);
        field b "signature" e.signature)
  in
  { Message.ref_id = e.id; digest = "sha256:" ^ Crypto.hex_encode (Typesec_crypto.Sha256.digest t) }

let effective_expires_at e =
  match e.typedid with
  | Some { expires_at = Some x; _ } -> Crypto.u64_min x e.expires_time
  | _ -> e.expires_time

(* ---- wire --------------------------------------------------------------- *)

let to_json e =
  let s v = Some (Ser.str v) in
  Ser.obj
    [
      ("authVersion", s e.auth_version);
      ("id", s e.id);
      ("type", s e.message_type);
      ("from", s (Did.as_str e.from));
      ("to", Some (Ser.list (fun d -> Ser.str (Did.as_str d)) e.to_));
      ("created_time", Some (Ser.u64 e.created_time));
      ("expires_time", Some (Ser.u64 e.expires_time));
      ("body", Some (Message.body_to_json e.body));
      ("typedid", Option.map Typedid.conversation_to_json e.typedid);
      ("kid", s e.kid);
      ("nonce", s e.nonce);
      ("ciphertext", s e.ciphertext);
      ("signature", s e.signature);
    ]

let fields =
  [
    "authVersion"; "id"; "type"; "from"; "to"; "created_time"; "expires_time"; "body"; "typedid"; "kid"; "nonce";
    "ciphertext"; "signature";
  ]

let decode r =
  let strs = Hashtbl.create 8 and times = Hashtbl.create 2 in
  let from = ref None and to_ = ref None and body = ref None and typedid = ref None in
  De.struct_ ~name:"DidEnvelope" ~fields ~defaults:[ "authVersion"; "typedid" ] ~deny_unknown:false
    (fun r -> function
      | "from" -> from := Some (Did.decode r)
      | "to" -> to_ := Some (De.seq Did.decode r)
      | ("created_time" | "expires_time") as k -> Hashtbl.replace times k (De.u64 r)
      | "body" -> body := Some (Message.decode_body r)
      | "typedid" -> typedid := De.option Typedid.decode_conversation r
      | k -> Hashtbl.replace strs k (De.string r))
    (fun () ->
      let s k = De.required k (Hashtbl.find_opt strs k) in
      let auth_version = Option.value ~default:"" (Hashtbl.find_opt strs "authVersion") in
      let id = s "id" in
      let message_type = s "type" in
      let from = De.required "from" !from in
      let to_ = De.required "to" !to_ in
      let created_time = De.required "created_time" (Hashtbl.find_opt times "created_time") in
      let expires_time = De.required "expires_time" (Hashtbl.find_opt times "expires_time") in
      let body = De.required "body" !body in
      let kid = s "kid" in
      let nonce = s "nonce" in
      let ciphertext = s "ciphertext" in
      let signature = s "signature" in
      {
        auth_version;
        id;
        message_type;
        from;
        to_;
        created_time;
        expires_time;
        body;
        typedid = !typedid;
        kid;
        nonce;
        ciphertext;
        signature;
      })
    r

let of_json s = De.from_string s decode
