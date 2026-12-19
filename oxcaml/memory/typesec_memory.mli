(** Marciana: capability-secured, information-flow-typed memory for AI agents
    (the [typesec-memory] crate, ported to OxCaml).

    This interface is the library's whole public surface; every other module
    is private. It carries the crate's invariants as types:
    - a vault operation needs a [('p, Space.resource) Capability.t] for the
      exact target space, and capabilities are minted only by a policy engine;
    - {!Record.stored} is abstract, so ordinary callers cannot read a record's
      content or attach a governed source scope (the Rust [pub(crate)]
      fields). {!Record.stored_to_json} / {!Record.stored_of_json} are the
      trusted persistence surface, exactly as Rust's record serde is;
    - recall is typed by a {!Label.clearance}: ['l Recall.t] values at
      different clearances have different types;
    - {!Cognition.Prepared.t} has no constructor, printer or serializer
      outside the vault's guarded preparation path. *)

open Typesec

module Time : sig
  type t = private { sec : int64; nsec : int }
  (** [chrono::DateTime<Utc>]: seconds since the epoch and nanoseconds.
      Seconds are [int64] so the module also works where [int] has 31 or 32
      bits (the js_of_ocaml / wasm_of_ocaml build in [wasm/js]). *)

  val make : sec:int64 -> nsec:int -> t
  val unix_epoch : t
  val of_seconds : int64 -> t
  val ymd_hms : int -> int -> int -> int -> int -> int -> t
  val now : unit -> t
  val compare : t -> t -> int
  val le : t -> t -> bool
  val lt : t -> t -> bool
  val min : t -> t -> t
  val max : t -> t -> t
  val add_nanos : t -> int -> t
  val add_seconds : t -> int -> t
  val add_minutes : t -> int -> t
  val add_hours : t -> int -> t
  val add_days : t -> int -> t
  val to_string : t -> string
  (** chrono's serde form, e.g. [2024-01-01T00:00:00Z]. *)

  val to_rfc3339 : t -> string
  val parse : string -> t option
end

module Label : sig
  type t = Public | Internal | Sensitive | Secret

  val compare : t -> t -> int
  val le : t -> t -> bool
  val name : t -> string
  val parse : string -> t option
  val from_name : string -> t
  (** Record labels: unknown names fail closed to [Secret]. *)

  val join : t -> t -> t
  val min : t -> t -> t

  type 'l clearance
  (** The [Clearance] trait: only the four sealed privacy levels have one. *)

  val public : Secure_value.public clearance
  val internal : Secure_value.internal clearance
  val sensitive : Secure_value.sensitive clearance
  val secret : Secure_value.secret clearance
  val ceiling : 'l clearance -> t
end

module Space : sig
  type resource
  (** Phantom resource kind of capabilities minted against a memory space. *)

  type t

  val create : string -> string -> t
  (** [create owner space]: resource id [memory/<owner>/<space>]. *)

  val owner : t -> string
  val space : t -> string
  val resource_id : t -> string
  val resource_type : string

  type id = string

  val next_id : unit -> id
  (** [mem-<micros:016x><counter:08x><random:016x>]. *)

  val record_resource_id : t -> id -> string

  type kind = Episodic | Semantic | Procedural | Profile

  val kind_name : kind -> string
end

module Scope : sig
  type t
  (** [GovernedSourceScope]: a canonical lowercase [sha256:] digest. *)

  type error = Invalid_scope

  val error_to_string : error -> string
  val of_digest : string -> (t, error) result
  val to_string : t -> string
  val equal : t -> t -> bool
end

module Record : sig
  type content = { text : string; attributes : (string * Json.t) list }

  val text : string -> content

  type entity = { name : string; entity_kind : string }

  val entity : string -> string -> entity

  type provenance =
    | Envelope of { envelope_id : string }
    | Operator
    | Guarded_tool of { tool : string; call_id : string option }
    | Conversation
    | Model_text
    | Cognition of {
        job_id : string;
        source_ids : Space.id list;
        source_digest : string;
        algorithm : string;
        algorithm_version : string;
      }

  val default_label : provenance -> Label.t
  val is_untrusted : provenance -> bool

  type draft

  val draft : Space.kind -> content -> provenance -> draft
  val with_label : Label.t -> draft -> draft
  val with_entities : entity list -> draft -> draft
  val valid_from : Time.t -> draft -> draft
  val expires_at : Time.t -> draft -> draft
  val for_purposes : string list -> draft -> draft
  val content_text : draft -> string
  val draft_kind : draft -> Space.kind
  val draft_provenance : draft -> provenance
  val draft_label : draft -> Label.t option
  val draft_entities : draft -> entity list
  val draft_purposes : draft -> string list
  val draft_to_json : draft -> Json.t
  val draft_of_json : Json.t -> (draft, string) result

  type stored

  val id : stored -> Space.id
  val space_id : stored -> string
  val kind : stored -> Space.kind
  val label : stored -> Label.t
  val quarantined : stored -> bool
  val entities : stored -> entity list
  val provenance : stored -> provenance
  val governed_source_scope : stored -> Scope.t option
  val observed_at : stored -> Time.t
  val valid_from_of : stored -> Time.t
  val invalid_at : stored -> Time.t option
  val expires_at_of : stored -> Time.t option
  val purposes : stored -> string list
  val is_valid_at : stored -> Time.t -> bool
  val is_expired_at : stored -> Time.t -> bool

  val with_invalid_at : Time.t option -> stored -> stored
  (** Metadata is public in Rust; backends set [invalid_at] when they
      invalidate. Content and governed scope have no setter. *)

  val stored_to_json : stored -> Json.t
  (** Trusted persistence surface: carries plaintext content. *)

  val stored_of_json : Json.t -> (stored, string) result
  (** Trusted persistence surface: reconstructs content and scope. *)
end

module Error : sig
  type store = Unsupported | Backend of string
  type governed = Governed_unavailable

  type apply =
    | Policy_unavailable
    | Authority_verifier_unavailable
    | Unsupported_schema of int
    | Invalid_binding of string
    | Missing_binding
    | Binding_mismatch of string
    | Missing_purpose
    | Invalid_source_set of string
    | Invalid_source of { id : Space.id; reason : string }
    | Source_manifest_mismatch
    | Joined_label_mismatch
    | Source_scope_mismatch
    | Invalid_plan of string
    | Limit_exceeded of string
    | Serialization of string
    | Authority

  type commit = Stale_source of Space.id | Idempotency_conflict | Invalid_outcome | Commit_store of store
  type recovery = Recovery_policy_unavailable | Invalid_request | Unavailable

  type t =
    | Space_mismatch of { capability_space : string; target_space : string }
    | Capability of Capability.use_error
    | Not_found of string
    | Policy_denied of { action : string; detail : string }
    | Above_ceiling of { id : string; label : string; ceiling : string }
    | Governed_source_verification of governed
    | Governed_source_scope_mismatch
    | Already_invalidated of string
    | Disjoint_source_purposes
    | Store of store
    | Cognition of apply
    | Cognition_commit of commit
    | Cognition_recovery of recovery

  val store_to_string : store -> string
  val governed_to_string : governed -> string
  val apply_to_string : apply -> string
  val commit_to_string : commit -> string
  val recovery_to_string : recovery -> string
  val to_string : t -> string

  val is_permission_error : t -> bool
  (** What the Python binding raises as [PermissionError]. *)
end

module Visibility : sig
  (** Metadata used by trusted stores to prepare a stable ranking. Only the
      vault checks the caller's capability and policy. *)
  type t
  type facts = { inside : bool; unrestricted : bool; valid : bool; expired : bool; allowed : bool }

  val create :
    space_id:string -> purpose:string option -> valid_at:Time.t -> retention_at:Time.t ->
    include_quarantined:bool -> t
  val facts : t -> Record.stored -> facts
end

module Store : sig
  type query = {
    space_id : string option;
    kind : Space.kind option;
    max_label : Label.t option;
    valid_at : Time.t option;
    entity : string option;
    text_contains : string option;
    any_purpose : string list;
    include_quarantined : bool;
    include_invalidated : bool;
    limit : int option;
  }

  val empty_query : query
  val in_space : string -> query
  val matches : query -> Record.stored -> bool

  val query_records : Record.stored list -> query -> Record.stored list
  (** Filter, newest first (ties by id descending), then the limit. *)

  type batch_op = Put of Record.stored | Invalidate of { id : Space.id; at : Time.t }
  type 'a res = ('a, Error.store) result

  (** The [MemoryStore] trait: a trusted persistence seam, not an
      authorization boundary. *)
  type t = {
    put : Record.stored -> unit res;
    get : Space.id -> Record.stored option res;
    query : query -> Record.stored list res;
    invalidate : Space.id -> Time.t -> unit res;
    tombstone : Space.id -> bool res;
    apply_batch : batch_op list -> unit res;
    link : from:string -> rel:string -> to_:string -> Space.id -> unit res;
    neighborhood : string -> int -> Space.id list res;
  }

  val make :
    put:(Record.stored -> unit res) ->
    get:(Space.id -> Record.stored option res) ->
    query:(query -> Record.stored list res) ->
    invalidate:(Space.id -> Time.t -> unit res) ->
    tombstone:(Space.id -> bool res) ->
    ?apply_batch:(batch_op list -> unit res) ->
    ?link:(from:string -> rel:string -> to_:string -> Space.id -> unit res) ->
    ?neighborhood:(string -> int -> Space.id list res) ->
    unit ->
    t
  (** Trait defaults: a sequential, non-atomic batch; no graph. *)

  val in_memory : unit -> t * (unit -> int)
  (** [InMemoryStore] and its record count. *)

  val batch_op_to_json : batch_op -> Json.t
end

module Graph_store : sig
  val create : unit -> Store.t
  (** [GrustMemoryStore]: records plus an entity graph for neighborhoods. *)
end

module Index : sig
  type mutation = Upsert of Space.id | Remove of Space.id
  type error = Index_backend of string

  val error_to_string : error -> string
  val mutation_to_json : mutation -> Json.t

  type outbox = {
    push : mutation -> (unit, error) result;
    pending : unit -> (mutation list, error) result;
    ack : mutation -> (unit, error) result;
  }

  val in_memory_outbox : unit -> outbox

  (** [SemanticIndex]: ids in, ids out. Must not send content above
      [Internal] to a remote embedding service. *)
  type t = {
    index : Space.id -> Label.t -> string -> (unit, error) result;
    remove : Space.id -> (unit, error) result;
    search : string -> int -> (Space.id list, error) result;
  }

  val keyword : unit -> t
end

module Governed : sig
  val max_evidence_bytes : int

  type verification = private {
    scope : Scope.t;
    subject : string;
    space_id : string;
    context : Policy.context;
    evidence : string;
    draft_digest : string;
  }

  type verifier = { verify : verification -> (unit, Error.governed) result }

  val draft_digest : Record.draft -> string
end

module Recall : sig
  type query = {
    kind : Space.kind option;
    entity : string option;
    text_contains : string option;
    valid_at : Time.t option;
    include_quarantined : bool;
    limit : int option;
  }

  val all : query
  val text : string -> query

  type recalled = {
    id : Space.id;
    kind : Space.kind;
    label : Label.t;
    content : Record.content;
    entities : Record.entity list;
    provenance : Record.provenance;
    valid_from : Time.t;
  }

  type redacted = { r_id : Space.id; r_kind : Space.kind; r_label : Label.t; r_entities : Record.entity list }
  type 'l t = private { hits : recalled list; redacted : redacted list; ceiling : Label.t }

  val has_redactions : 'l t -> bool

  type forget_selector = Ids of Space.id list | Matching of query
  type tombstone = { forgotten : Space.id list; at : Time.t }

  type step =
    | Supersede of { superseded : Space.id list; replacement : Record.draft }
    | Invalidate of { ids : Space.id list }

  type plan = { steps : step list }

  val empty_plan : plan
  val then_ : step -> plan -> plan

  type report = { invalidated : Space.id list; created : Space.id list }

  val plan_to_json : plan -> Json.t
  val plan_of_json : Json.t -> (plan, string) result
end

module Cognition : sig
  type effect_ = Mutated | No_change

  type binding = {
    space_id : string;
    subject : string;
    purpose : string;
    governed_source_scope : Scope.t option;
    governed_scan_digest : string;
    snapshot_digest : string;
    plan_task_digest : string;
    authorization_receipt_digest : string;
    effective_projection : string list;
    source_manifest_digest : string;
    typedid_request_digest : string;
  }

  val binding_to_json : binding -> Json.t
  val binding_of_json : Json.t -> (binding, string) result
  val binding_canonical_digest : binding -> (string, Error.apply) result

  type authority = {
    a_space_id : string;
    a_subject : string;
    a_purpose : string;
    a_governed_source_scope : Scope.t option;
    job_id : string;
    algorithm : string;
    algorithm_version : string;
    a_governed_scan_digest : string;
    a_snapshot_digest : string;
    a_plan_task_digest : string;
    a_authorization_receipt_digest : string;
    a_effective_projection : string list;
    a_typedid_request_digest : string;
    policy_decision_id : string;
  }

  type authority_error = Authority_unavailable
  type authority_verifier = { revalidate : binding -> Policy.context -> (authority, authority_error) result }
  type precondition = { p_id : Space.id; record_digest : string }

  val source_precondition_for_record : Record.stored -> precondition

  type manifest = { sources : precondition list; digest : string; joined_label : Label.t }
  type key

  val key_for_authority : space_id:string -> subject:string -> purpose:string -> job_id:string -> (key, Error.apply) result
  val key_space_id : key -> string
  val key_authority_scope_digest : key -> string
  val key_job_id : key -> string
  val key_to_json : key -> Json.t
  val key_of_json : Json.t -> (key, string) result
  val validate_key : key -> (unit, Error.apply) result

  type audit = {
    schema_version : int;
    effect_ : effect_;
    operation_id : string;
    subject : string;
    space_id : string;
    purpose : string;
    governed_source_scope : Scope.t option;
    proposal_digest : string;
    binding_digest : string;
    source_manifest_digest : string;
    typedid_request_digest : string;
    governed_scan_digest : string;
    snapshot_digest : string;
    authorization_receipt_digest : string;
    policy_decision_id : string;
    evidence_digest : string;
    affected_ids : Space.id list;
    authority_revalidated_at : Time.t;
    prepared_at : Time.t;
  }

  val audit_schema_version : int

  type status = Applied | Already_applied

  type outcome = {
    status : status;
    o_effect : effect_;
    backend_commit_hash : string;
    prior_version : string;
    resulting_version : string;
    o_affected_ids : Space.id list;
    committed_at : Time.t;
    o_audit : audit;
  }

  val outcome_to_json : outcome -> Json.t
  val outcome_of_json : Json.t -> (outcome, string) result

  module Proposal : sig
    type t = {
      schema_version : int;
      effect_ : effect_;
      job_id : string;
      input_snapshot : string;
      source_digest : string;
      algorithm : string;
      algorithm_version : string;
      source_ids : Space.id list;
      joined_label : Label.t;
      drafts : Record.draft list;
      plan : Recall.plan;
      evidence : string list;
      created_at : Time.t;
      binding : binding option;
    }

    val schema_version : int
    val min_schema_version : int

    val create :
      job_id:string -> input_snapshot:string -> source_digest:string -> algorithm:string -> algorithm_version:string ->
      source_ids:Space.id list -> joined_label:Label.t -> t

    val with_drafts : Record.draft list -> t -> t
    val with_plan : Recall.plan -> t -> t
    val with_effect : effect_ -> t -> t
    val with_binding : binding -> t -> t
    val to_json : t -> Json.t

    val of_json_string : string -> (t, Error.apply) result
    (** The untrusted ingress: raw-body budget, current epoch only. *)

    val canonical_digest : t -> (string, Error.apply) result

    val debug : t -> string
    (** Redacted: schema, label, counts and binding presence only. *)
  end

  module Prepared : sig
    type t

    val idempotency_key : t -> key
    val proposal_digest : t -> string
    val effect_ : t -> effect_
    val source_preconditions : t -> precondition list
    val operations : t -> Store.batch_op list
    val index_outbox : t -> Index.mutation list
    val audit : t -> audit
    val canonical_digest : t -> string
  end

  (** [CognitionCommitStore]: there is no default; a backend checks every
      precondition and claims the key in one atomic transaction. *)
  type commit_store = {
    base : Store.t;
    recover_cognition : key -> string -> (outcome option, Error.commit) result;
    commit_cognition : Prepared.t -> (outcome, Error.commit) result;
  }

  module Input : sig
    type t

    val memories : t -> Recall.recalled list
    val manifest : t -> manifest
    val governed_source_scope : t -> Scope.t option
    val into_parts : t -> Recall.recalled list * manifest
  end

  module Limits : sig
    val max_source_count : int
    val max_source_bytes : int
    val max_proposal_bytes : int
    val max_identity_bytes : int
    val max_projection_fields : int
    val max_mutations : int
    val max_algorithm_bytes : int
    val max_evidence_items : int

    type budget

    val new_budget : unit -> budget
    val try_add : budget -> id:string -> text:string -> (unit, Error.apply) result
  end
end

module Vault : sig
  type plain
  type transactional
  type 'k t
  type 'p cap = ('p, Space.resource) Capability.t

  val create : Store.t -> plain t

  val create_with_content_search :
    (Visibility.t -> Record.stored list -> ceiling:Label.t -> limit:int -> Space.id list) ->
    Store.t -> plain t
  (** For trusted store implementations. After authorization, text and entity
      searches pass all ranked candidates to this selector. It must return
      the first visible IDs in order, respecting multiplicity and the limit.
      The vault checks every proposed hit in the same snapshot. Completeness
      depends on the store and selector. Listings still use the report path. *)

  val create_transactional : Cognition.commit_store -> transactional t
  val with_policy : Policy.engine -> 'k t -> 'k t
  val with_index : Index.t -> 'k t -> 'k t
  val with_index_outbox : Index.outbox -> 'k t -> 'k t
  val with_cognition_authority : Cognition.authority_verifier -> 'k t -> 'k t
  val with_governed_source_verifier : Governed.verifier -> 'k t -> 'k t

  val store : 'k t -> Store.t
  (** The trusted backend seam: bypasses vault authorization. *)

  type audit_event = { action : string; subject : string; space : string; detail : string }

  val add_audit_sink : (audit_event -> unit) -> unit

  type 'a res = ('a, Error.t) result
  type split = Recall.recalled list * Recall.redacted list

  val remember : 'k t -> Space.t -> Perm.write cap -> Record.draft -> Space.id res

  val remember_governed :
    'k t -> Space.t -> Perm.write cap -> Record.draft -> Scope.t -> string -> Policy.context -> Space.id res

  val recall : 'k t -> Space.t -> Perm.read cap -> Recall.query -> Policy.context -> 'l Label.clearance -> 'l Recall.t res
  val recall_at : 'k t -> Space.t -> Perm.read cap -> Recall.query -> Policy.context -> Label.t -> split res
  val recall_ids_at : 'k t -> Space.t -> Perm.read cap -> Space.id list -> Time.t -> Label.t -> Policy.context -> split res
  val recall_neighborhood : 'k t -> Space.t -> Perm.read cap -> string -> int -> Label.t -> Policy.context -> split res
  val recall_semantic : 'k t -> Space.t -> Perm.read cap -> string -> int -> Label.t -> Policy.context -> split res
  val reveal : 'k t -> Space.t -> Perm.read_sensitive cap -> Space.id -> Policy.context -> Record.content res
  val reveal_secret : 'k t -> Space.t -> Perm.read_secret cap -> Space.id -> Policy.context -> Record.content res
  val repair_index : 'k t -> Space.t -> Perm.write cap -> Policy.context -> int res
  val consolidate : 'k t -> Space.t -> Perm.write cap -> Recall.plan -> Recall.report res
  val forget : 'k t -> Space.t -> Perm.delete cap -> Recall.forget_selector -> Recall.tombstone res
  val reap_expired : 'k t -> Space.t -> Perm.delete cap -> Time.t -> Recall.tombstone res

  val cognition_source_manifest :
    'k t -> Space.t -> Perm.read cap -> Space.id list -> Policy.context -> Cognition.manifest res

  val governed_cognition_source_manifest :
    'k t -> Space.t -> Perm.read cap -> Space.id list -> Policy.context -> Scope.t -> Cognition.manifest res

  val cognition_input_at :
    'k t -> Space.t -> Perm.read cap -> Space.id list -> Policy.context -> Label.t -> Cognition.Input.t res

  val governed_cognition_input_at :
    'k t -> Space.t -> Perm.read cap -> Space.id list -> Policy.context -> Label.t -> Scope.t -> Cognition.Input.t res

  val apply_cognition :
    transactional t -> Space.t -> Perm.write cap -> Cognition.Proposal.t -> Policy.context -> Cognition.outcome res

  val recover_cognition_outcome :
    transactional t -> Space.t -> Perm.write cap -> job_id:string -> proposal_digest:string -> Policy.context ->
    Cognition.outcome res
end

module Extract : sig
  type episode = { text : string; provenance : Record.provenance }

  val model_text : string -> episode
  val operator : string -> episode

  type summary = { id : Space.id; gist : string }
  type error = Extract_backend of string

  val error_to_string : error -> string

  (** The [Extractor] trait: output is data, never writes. *)
  type t = {
    extract : episode -> summary list -> (Record.draft list, error) result;
    plan : Record.draft list -> summary list -> (Recall.plan, error) result;
  }

  val no_plan : Record.draft list -> summary list -> (Recall.plan, error) result
  val rule : ?kind:Space.kind -> unit -> t
end

module Ollama : sig
  type http = { post_json : url:string -> headers:(string * string) list -> Json.t -> (Json.t, string) result }
  (** The [post_json] half of [HttpClient]; [Typesec_http.client] fits. *)

  type t

  val create : base_url:string -> model:string -> http -> t
  (** [OllamaExtractor::with_http]. For [OllamaExtractor::new] (over
      libcurl) use [Typesec_memory_ollama.create]. *)

  val extractor : t -> Extract.t
end

module Conformance : sig
  val schema_version : int

  val run_store_conformance : Store.t -> graph:bool -> (unit, string) result
  (** The embedded fixture corpus; the error names the deviating case. *)

  val corpus_counts : unit -> int * int * int
  (** Records, queries and neighborhood cases in the embedded corpus. *)
end

module Router : sig
  val tool_recall : string
  val tool_remember : string
  val tool_forget : string
  val bindings : unit -> Tool_guard.binding list

  type 'k t

  val create : ?max_clearance:Label.t -> 'k Vault.t -> Policy.engine -> 'k t
  val with_max_clearance : Label.t -> 'k t -> 'k t
  val vault : 'k t -> 'k Vault.t

  val handle : 'k t -> subject:string -> Tool_guard.request -> Policy.context -> (Json.t, Error.t) result
  (** Dispatch one normalized memory tool call ([MemoryToolRouter::handle]). *)
end

module Receipt : sig
  type decision = {
    subject : string;
    action : string;
    resource : string;
    decided_at : Time.t;
    ttl_seconds : int;
    tool : string option;
    call_id : string option;
  }

  type issuer = { issue : decision -> string }
  (** The signing seam. [Typesec_memory_receipts.issuer] (library
      [typesec_memory_receipts], the Rust [receipts] feature) supplies the
      real ed25519 issuer from [Typesec_receipt]. *)

  val decision_of_tombstone : Recall.tombstone -> subject:string -> Space.t -> ttl_seconds:int -> decision
  val issue_receipt : Recall.tombstone -> issuer -> subject:string -> Space.t -> ttl_seconds:int -> string
end
