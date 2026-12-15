(* Agent typestate (`typesec_core::typestate`). The state lives only in the
   phantom parameter; the record holds the subject once authenticated. *)

type unauthenticated = [ `Unauthenticated ]
type authenticated = [ `Authenticated ]
type 's agent = { subject : string option; engine : Policy.engine } constraint 's = [< `Unauthenticated | `Authenticated ]

module Token = struct
  type t = { mutable secret : Bytes.t }

  let create s = { secret = Bytes.of_string s }
  let expose t = Bytes.to_string t.secret
  let is_empty t = Bytes.length t.secret = 0
  let to_string _ = "Token(<redacted>)"

  let zeroize t =
    Bytes.fill t.secret 0 (Bytes.length t.secret) '\000';
    t.secret <- Bytes.empty
end

type credentials = { mutable subject : string; token : Token.t }

let credentials ~subject ~token = { subject; token = Token.create token }

let credentials_to_string (c : credentials) =
  Printf.sprintf "Credentials { subject: %S, token: %s }" c.subject (Token.to_string c.token)

let zeroize_credentials (c : credentials) =
  c.subject <- "";
  Token.zeroize c.token

type error = Auth_failed of string | Capability of Capability.error

let error_to_string = function
  | Auth_failed reason -> "authentication failed: " ^ reason
  | Capability e -> "capability request failed: " ^ Capability.error_to_string e

type authenticator = credentials -> (string, error) result

let create engine : unauthenticated agent = { subject = None; engine }
let authenticated subject (a : unauthenticated agent) : authenticated agent = { subject = Some subject; engine = a.engine }

let authenticate_with a creds (verify : authenticator) =
  match verify creds with
  | Error e -> Error e
  | Ok "" -> Error (Auth_failed "authenticator returned an empty subject")
  | Ok subject -> Ok (authenticated subject a)

let authenticate_unverified a (creds : credentials) =
  if creds.subject = "" then Error (Auth_failed "subject cannot be empty")
  else if Token.is_empty creds.token then Error (Auth_failed "token cannot be empty")
  else Ok (authenticated creds.subject a)

(* An authenticated agent always holds a subject: only the two functions
   above build one, and both set it. *)
let subject (a : authenticated agent) = match a.subject with Some s -> s | None -> assert false
let engine (a : authenticated agent) = a.engine

let to_string (a : _ agent) =
  match a.subject with
  | Some s -> Printf.sprintf "Agent { subject: Some(%S), state: \"typesec_core::typestate::Authenticated\", .. }" s
  | None -> "Agent { subject: None, state: \"typesec_core::typestate::Unauthenticated\", .. }"
