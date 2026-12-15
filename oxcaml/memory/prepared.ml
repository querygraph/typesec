(* `PreparedCognitionCommit`: the vault-prepared input to one authoritative
   cognition transaction. Abstract in the facade with no constructor, no
   printer and no serializer: only the guarded preparation path builds one,
   and trusted commit stores borrow its parts. *)

open Typesec

type t = {
  key : Cognition_types.key;
  proposal_digest : string;
  source_preconditions : Cognition_types.precondition list;
  operations : Store.batch_op list;
  index_outbox : Index.mutation list;
  audit : Cognition_types.audit;
}

let make ~key ~proposal_digest ~source_preconditions ~operations ~index_outbox ~audit =
  { key; proposal_digest; source_preconditions; operations; index_outbox; audit }

let idempotency_key t = t.key
let proposal_digest t = t.proposal_digest
let effect_ t = t.audit.effect_
let source_preconditions t = t.source_preconditions
let operations t = t.operations
let index_outbox t = t.index_outbox
let audit t = t.audit

let canonical_digest t =
  Digest.tagged Digest.prepared_commit_domain
    (Json.Object
       [ ("idempotencyKey", Cognition_types.key_to_json t.key); ("proposalDigest", Json.String t.proposal_digest);
         ("sourcePreconditions", Serde.list_enc Cognition_types.precondition_to_json t.source_preconditions);
         ("operations", Serde.list_enc Store.batch_op_to_json t.operations);
         ("indexOutbox", Serde.list_enc Index.mutation_to_json t.index_outbox);
         ("audit", Cognition_types.audit_to_json t.audit) ])

(* `CognitionCommitStore`: a store plus the atomic cognition transaction.
   There is no default: a backend must check every precondition and claim
   the idempotency key atomically. *)
type commit_store = {
  base : Store.t;
  recover_cognition : Cognition_types.key -> string -> (Cognition_types.outcome option, Error.commit) result;
  commit_cognition : t -> (Cognition_types.outcome, Error.commit) result;
}
