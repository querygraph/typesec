(* Build the vault-prepared commit (`cognition/prepare.rs`): deterministic
   output ids, derived drafts re-provenanced to the cognition job, purposes
   narrowed to the binding's, retention capped at the earliest source
   deadline, labels raised to the source join. *)

module C = Cognition_types
module VT = Vault_types

let ( let* ) = Result.bind

let secure_derived_draft (d : Record.draft) (p : Proposal.t) (b : C.binding) canonical_source_ids retention_ceiling =
  let d =
    { d with
      provenance =
        Record.Cognition
          { job_id = p.job_id; source_ids = canonical_source_ids; source_digest = p.source_digest; algorithm = p.algorithm;
            algorithm_version = p.algorithm_version };
      purposes = [ b.purpose ] }
  in
  match retention_ceiling with
  | None -> d
  | Some c -> { d with expires_at = Some (match d.expires_at with Some e -> Time.min e c | None -> c) }

type parts = { operations : Store.batch_op list; index_outbox : Index.mutation list; affected_ids : Space.id list }

let build space (p : Proposal.t) (b : C.binding) output_count (sources : Record.stored list) label_floor proposal_digest
    prepared_at : parts =
  let canonical_source_ids = if output_count = 0 then [] else List.sort String.compare p.source_ids in
  let retention_ceiling =
    List.fold_left
      (fun acc (r : Record.stored) ->
        match (acc, r.expires_at) with None, e -> e | Some a, Some e -> Some (Time.min a e) | a, None -> a)
      None sources
  in
  let ops = ref [] and outbox = Hashtbl.create 16 and affected = ref [] and ordinal = ref 0 in
  let add_invalidations ids =
    List.iter
      (fun id ->
        ops := Store.Invalidate { id; at = prepared_at } :: !ops;
        Hashtbl.replace outbox id (Index.Remove id);
        affected := id :: !affected)
      ids
  in
  let add_record d =
    let id = Identity.deterministic_output_id space p proposal_digest !ordinal in
    incr ordinal;
    let d = secure_derived_draft d p b canonical_source_ids retention_ceiling in
    let r = Vault.build_record_with_id_at_and_scope space d (Some label_floor) id prepared_at b.governed_source_scope in
    ops := Store.Put r :: !ops;
    Hashtbl.replace outbox id (Index.Upsert id);
    affected := id :: !affected
  in
  List.iter add_record p.drafts;
  List.iter
    (function
      | VT.Invalidate { ids } -> add_invalidations ids
      | VT.Supersede { superseded; replacement } -> add_invalidations superseded; add_record replacement)
    p.plan.steps;
  let affected_ids = List.sort_uniq String.compare !affected in
  (* a BTreeMap keyed by id: one mutation per id, in id order *)
  let index_outbox = List.map (fun id -> Hashtbl.find outbox id) affected_ids in
  { operations = List.rev !ops; index_outbox; affected_ids }

let effect_is_exact (effect_ : C.effect_) (parts : parts) =
  let n = List.length parts.affected_ids in
  match effect_ with
  | C.Mutated -> n > 0 && List.length parts.operations = n && List.length parts.index_outbox = n
  | C.No_change -> n = 0 && parts.operations = [] && parts.index_outbox = []

let prepare_commit space (p : Proposal.t) (b : C.binding) (a : C.authority) authority_revalidated_at sources
    (manifest : C.manifest) (identity : Identity.t) now : (Prepared.t, Error.apply) result =
  if Time.lt now authority_revalidated_at then Error Error.Authority
  else
    let output_count = Limits.output_count p in
    let* () = Limits.validate_prepared_expansion p output_count in
    let parts = build space p b output_count sources manifest.joined_label identity.proposal_digest now in
    let* () = Limits.validate_affected_id_budget parts.affected_ids in
    if parts.affected_ids <> identity.expected_affected_ids || (not (effect_is_exact p.effect_ parts))
       || List.length parts.affected_ids > Limits.max_mutations
    then Error (Error.Invalid_plan "prepared mutation identity drift")
    else
      Ok
        (Prepared.make ~key:identity.key ~proposal_digest:identity.proposal_digest ~source_preconditions:manifest.sources
           ~operations:parts.operations ~index_outbox:parts.index_outbox
           ~audit:
             { C.schema_version = C.audit_schema_version; effect_ = p.effect_; operation_id = p.job_id; subject = b.subject;
               space_id = b.space_id; purpose = b.purpose; governed_source_scope = b.governed_source_scope;
               proposal_digest = identity.proposal_digest; binding_digest = identity.binding_digest;
               source_manifest_digest = b.source_manifest_digest; typedid_request_digest = b.typedid_request_digest;
               governed_scan_digest = b.governed_scan_digest; snapshot_digest = b.snapshot_digest;
               authorization_receipt_digest = b.authorization_receipt_digest; policy_decision_id = a.policy_decision_id;
               evidence_digest = identity.evidence_digest; affected_ids = parts.affected_ids;
               authority_revalidated_at; prepared_at = now })
