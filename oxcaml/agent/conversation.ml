(* Conversation consent typestate. *)

open Typesec

type proposed = [ `Proposed ]
type awaiting_consent = [ `Awaiting_consent ]
type consented = [ `Consented ]

type 's t = {
  peer : string;
  purpose : string option;
  scopes : string list;
  consent : (Perm.delegate, Resource.generic) Capability.t option;
  state : string;
}
  constraint 's = [< `Proposed | `Awaiting_consent | `Consented ]

let transition state (c : _ t) : _ t = { peer = c.peer; purpose = c.purpose; scopes = c.scopes; consent = c.consent; state }
let propose peer : proposed t = { peer; purpose = None; scopes = []; consent = None; state = "Proposed" }
let with_purpose purpose (c : proposed t) : proposed t = { c with purpose = Some purpose }
let request_consent scopes (c : proposed t) : awaiting_consent t = transition "AwaitingConsent" { c with scopes }
let peer (c : _ t) = c.peer
let purpose (c : _ t) = c.purpose
let resource_id (c : _ t) = "conversation/" ^ c.peer
let requested_scopes (c : awaiting_consent t) = c.scopes

let grant_via_with (c : awaiting_consent t) engine ~subject (options : Capability.options) =
  let options =
    match c.purpose with Some p -> { options with context = { options.context with purpose = Some p } } | None -> options
  in
  let resource = resource_id c in
  let refusal scope =
    match Policy.check engine ~subject ~action:scope ~resource options.context with
    | Policy.Allow -> None
    | Policy.Deny reason -> Some (Printf.sprintf "%s': %s" scope reason)
    | Policy.Delegate _ -> Some (scope ^ "': no engine decided")
  in
  match List.find_map refusal c.scopes with
  | Some refused -> Error (c, Capability.Denied ("consent scope '" ^ refused))
  | None -> (
      match Capability.mint_for_id Perm.delegate engine options ~subject ~resource with
      | Ok consent -> Ok ({ (transition "Consented" c) with consent = Some consent } : consented t)
      | Error e -> Error (c, e))

let grant_via c engine ~subject = grant_via_with c engine ~subject Capability.default_options
let consented_scopes (c : consented t) = c.scopes
let covers (c : consented t) action = List.mem action c.scopes

(* A consented conversation is built only by [grant_via_with], which sets
   the capability. *)
let consent (c : consented t) = match c.consent with Some cap -> cap | None -> assert false

let to_string (c : _ t) =
  Printf.sprintf "Conversation { peer: %S, purpose: %s, scopes: [%s], state: \"typesec_agent::conversation::%s\", .. }"
    c.peer
    (match c.purpose with Some p -> Printf.sprintf "Some(%S)" p | None -> "None")
    (String.concat ", " (List.map (Printf.sprintf "%S") c.scopes))
    c.state
