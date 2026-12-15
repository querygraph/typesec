(** DID documents and the resolver boundary ([did/document.rs]). *)

type verification_method = {
  id : string;  (** DID URL of the key *)
  method_type : string;  (** wire name ["type"] *)
  controller : Did.t;
  public_key_hex : string;
  key_version : Int64.t option;
  key_status : string option;  (** ["active"] or ["previous"] *)
}

val local_method : string -> Did.t -> string -> verification_method
(** [VerificationMethod::local]: a ["TypesecDemoKey2026"] method. *)

val public_key : verification_method -> (string, Did_error.t) result

type service = { service_id : string; service_type : string; service_endpoint : string }

type t = {
  doc_id : Did.t;
  verification_method : verification_method list;
  authentication : string list;
  key_agreement : string list;
  service : service list;
}

val single_key : Did.t -> string -> t
(** One key used for authentication and key agreement ([#key-1]). *)

val with_signing_and_agreement_keys : Did.t -> signing_public:string -> agreement_public:string -> t
(** Ed25519 [#key-1] for authentication, X25519 [#key-2] for agreement. *)

val authentication_key : t -> string -> (verification_method, Did_error.t) result
(** The method [kid], which must be listed under [authentication]. *)

val key_agreement_key : t -> (verification_method, Did_error.t) result
(** The first key-agreement method. *)

val key_agreement_keys : t -> (verification_method list, Did_error.t) result

(** {1 Resolution} *)

type resolver = { resolve : Did.t -> (t, Did_error.t) result }
(** The [DidResolver] trait. *)

val static_resolver : t list -> resolver
(** [StaticDidResolver]: by document id; a later document replaces an
    earlier one with the same id. Unknown DIDs are [Unresolved]. *)

(** {1 Wire} *)

val method_to_json : verification_method -> string
val to_json : t -> string
val decode : Typesec_serde.Serde_de.reader -> t
