(* The public facade: every other module of the library is private, and
   typesec_memory.mli decides what is exported and what stays abstract. *)

module Time = Time
module Label = Label
module Space = Space
module Scope = Scope

module Record = struct
  include Record

  let draft_of_json = Serde.run draft_of_json
  let stored_of_json = Serde.run stored_of_json
end

module Error = Error
module Visibility = Visibility
module Store = Store
module Graph_store = Graph_store
module Index = Index
module Governed = Governed

module Recall = struct
  include Vault_types

  type query = recall_query = {
    kind : Space.kind option;
    entity : string option;
    text_contains : string option;
    valid_at : Time.t option;
    include_quarantined : bool;
    limit : int option;
  }

  type 'l t = 'l recall = { hits : recalled list; redacted : redacted list; ceiling : Label.t }

  let plan_of_json = Serde.run plan_of_json
end

module Cognition = struct
  include Cognition_types

  let binding_to_json b = binding_to_json b
  let binding_of_json = Serde.run binding_of_json
  let key_of_json = Serde.run key_of_json
  let outcome_of_json = Serde.run outcome_of_json
  let binding_canonical_digest = Apply.binding_canonical_digest
  let source_precondition_for_record = Apply.source_precondition_for_record
  let key_for_authority = Identity.key_for_authority

  module Proposal = struct
    include Proposal

    let of_json_string = Apply.proposal_of_json_string
    let canonical_digest = Apply.proposal_canonical_digest
  end

  module Prepared = Prepared

  type commit_store = Prepared.commit_store = {
    base : Store.t;
    recover_cognition : key -> string -> (outcome option, Error.commit) result;
    commit_cognition : Prepared.t -> (outcome, Error.commit) result;
  }

  module Input = Input
  module Limits = Limits
end

module Vault = struct
  include Vault

  type 'a res = ('a, Error.t) result
  type split = Recall.recalled list * Recall.redacted list

  let consolidate = Lifecycle.consolidate
  let forget = Lifecycle.forget
  let reap_expired = Lifecycle.reap_expired
  let cognition_source_manifest = Apply.cognition_source_manifest
  let governed_cognition_source_manifest = Apply.governed_cognition_source_manifest
  let cognition_input_at = Input.cognition_input_at
  let governed_cognition_input_at = Input.governed_cognition_input_at
  let apply_cognition = Apply.apply_cognition
  let recover_cognition_outcome = Recovery.recover_cognition_outcome
end

module Extract = Extract
module Ollama = Ollama
module Conformance = Conformance
module Router = Router
module Receipt = Receipt
