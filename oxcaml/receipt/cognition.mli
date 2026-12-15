(** [CognitionCommitReceipt]: offline-verifiable evidence for one committed
    Marciana cognition application. The receipt is abstract: it exists only
    after validation, by {!make} or by decoding signed wire bytes. *)

type effect_ = Typesec.Cognition.t = Mutated | No_change

val effect_name : effect_ -> string
(** ["mutated"] or ["no_change"]. *)

val schema_version : int
(** The current durable wire schema, 3. *)

val max_identity_bytes : int
val max_affected_id_count : int
val max_affected_id_bytes : int

(** [CognitionCommitReceiptClaims]: untrusted evidence to validate. *)
type claims = {
  effect_ : effect_;
  subject : string;
  resource : string;
  job_id : string;
  governed_source_scope : string option;
  typedid_request_digest : string;
  proposal_digest : string;
  governed_scan_digest : string;
  input_snapshot_digest : string;
  policy_decision_digest : string;
  authorization_receipt_digest : string;
  prior_version : string;
  resulting_version : string;
  affected_ids : string list;
  backend_commit_id : string;
  authority_revalidated_at : Time.t;
  prepared_at : Time.t;
  committed_at : Time.t;
  issued_at : Time.t;
}

type t

val make : claims -> ttl:Time.span -> (t, Receipt_error.t) result
(** Expiry is [prepared_at + ttl]; a non-positive or overflowing [ttl] and
    any incomplete or inconsistent claim are [Invalid_claims]. *)

val validate : t -> (unit, Receipt_error.t) result

val equal : t -> t -> bool

(** {1 Accessors} *)

val schema : t -> int
val effect_ : t -> effect_
val subject : t -> string
val resource : t -> string
val job_id : t -> string
val governed_source_scope : t -> string option
val typedid_request_digest : t -> string
val proposal_digest : t -> string
val governed_scan_digest : t -> string
val input_snapshot_digest : t -> string
val policy_decision_digest : t -> string
val authorization_receipt_digest : t -> string
val prior_version : t -> string
val resulting_version : t -> string
val affected_ids : t -> string list
val backend_commit_id : t -> string
val authority_revalidated_at : t -> Time.t
val prepared_at : t -> Time.t
val committed_at : t -> Time.t
val issued_at : t -> Time.t
val expires_at : t -> Time.t

(** {1 Wire} *)

val to_json : t -> string
(** serde_json, camelCase, [governedSourceScope] omitted when absent. *)

val decode : Typesec_serde.Serde_de.reader -> t
(** Strict decoding ([deny_unknown_fields], [schemaVersion] and [effect]
    required), then {!validate}: a validation failure is a bare custom error
    "invalid receipt claims: ...". *)
