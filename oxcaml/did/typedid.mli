(** TypeDID conversation metadata, negotiable profiles and the profile
    resolver boundary ([did/typedid.rs]). *)

type mode = Send | Request_reply

val mode_name : mode -> string
(** The snake_case wire name: ["send"], ["request_reply"]. *)

type conversation = {
  conversation_id : string;
  mode : mode;
  profile : string;
  protocol : string;  (** e.g. [a2a], [acp], [band], [https] *)
  expires_at : Int64.t option;  (** unix seconds *)
}

val conversation : string -> mode -> profile:string -> protocol:string -> conversation
val with_expires_at : Int64.t -> conversation -> conversation

type profile = {
  id : string;
  did_methods : string list;
  signing : string list;
  key_agreement : string list;
  encryption : string list;
  transport_bindings : string list;
  modes : mode list;
  max_payload_bytes : int option;
  required_claims : string list;
  policy_actions : string list;
  retention : string option;
  audit : string option;
}

val ed25519_x25519_chacha20 : unit -> profile
(** The default profile of the built-in key store. *)

val is_compatible_with : profile -> profile -> protocol:string -> mode -> bool

type negotiated = {
  n_id : string;
  n_max_payload_bytes : int option;  (** the stricter cap *)
  n_required_claims : string list;  (** union, local first *)
  n_policy_actions : string list;  (** intersection, local order *)
  n_retention : string option;
  n_audit : string option;
}

val negotiate : profile list -> profile list -> protocol:string -> mode -> (negotiated, Did_error.t) result
(** The first compatible (local, remote) pair whose retention and audit
    postures agree. *)

type profile_resolver = { resolve_profiles : string -> (profile list, Did_error.t) result }

val static_profile_resolver : (string * profile list) list -> profile_resolver

(** {1 Wire} *)

val conversation_to_json : conversation -> string
val decode_conversation : Typesec_serde.Serde_de.reader -> conversation
val decode_mode : Typesec_serde.Serde_de.reader -> mode
val mode_to_json : mode -> string
val profile_to_json : profile -> string
val decode_profile : Typesec_serde.Serde_de.reader -> profile
