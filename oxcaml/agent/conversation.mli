(** Conversation typestate: "ask before acting" ([typesec_agent::conversation]).

    {v
    proposed ──request_consent──▶ awaiting_consent ──grant_via(engine)──▶ consented
    v}

    Only [grant_via] produces a [consented t], and it does so only after a
    policy engine allowed every requested scope and minted the consent
    capability ([delegate] on [conversation/<peer>]). [consent] exists only
    on [consented t]. The state parameter is closed: a fourth state is
    ill-formed. *)

open Typesec

type proposed = [ `Proposed ]
type awaiting_consent = [ `Awaiting_consent ]
type consented = [ `Consented ]
type 's t constraint 's = [< `Proposed | `Awaiting_consent | `Consented ]

val propose : string -> proposed t
val with_purpose : string -> proposed t -> proposed t
val request_consent : string list -> proposed t -> awaiting_consent t

val peer : 's t -> string
val purpose : 's t -> string option

val resource_id : 's t -> string
(** ["conversation/<peer>"]: the resource consent is minted against. *)

val requested_scopes : awaiting_consent t -> string list

val grant_via :
  awaiting_consent t -> Policy.engine -> subject:string -> (consented t, awaiting_consent t * Capability.error) result
(** [grant_via_with] with the default mint options. *)

val grant_via_with :
  awaiting_consent t ->
  Policy.engine ->
  subject:string ->
  Capability.options ->
  (consented t, awaiting_consent t * Capability.error) result
(** Every requested scope must be allowed as an action on [resource_id],
    then [delegate] is minted (audited) on it. The declared purpose
    overrides any purpose in [options.context]. On refusal the awaiting
    conversation comes back unchanged with
    [Denied "consent scope '<scope>': <reason>"]. *)

val consented_scopes : consented t -> string list
val covers : consented t -> string -> bool
val consent : consented t -> (Perm.delegate, Resource.generic) Capability.t

val to_string : 's t -> string
