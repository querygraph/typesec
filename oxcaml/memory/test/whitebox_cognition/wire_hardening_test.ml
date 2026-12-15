(* `extract/tests/wire_hardening.rs`: strict nested proposal wire decoding. *)

open Typesec
open Check
open Fixture
module VT = Vault_types

(* `extract/tests.rs`'s [digest]: a fill-character digest. *)
let fill_digest c = "sha256:" ^ String.make 64 c


let proposal_value () =
  let source = "mem-source" in
  let draft =
    Record.draft Space.Semantic (Record.text "derived summary")
      (Record.Guarded_tool { tool = "trusted-tool"; call_id = Some "call-1" })
    |> Record.with_entities [ Record.entity "Alice" "person" ]
  in
  Proposal.create ~job_id:"job-1" ~input_snapshot:(fill_digest '1') ~source_digest:(fill_digest '2')
    ~algorithm:"community-summary" ~algorithm_version:"model-v3" ~source_ids:[ source ] ~joined_label:Label.Internal
  |> Proposal.with_drafts [ draft ]
  |> Proposal.with_plan (VT.then_ (VT.Supersede { superseded = [ source ]; replacement = draft }) VT.empty_plan)
  |> Proposal.to_json

let insert_unknown = insert_key "authorizationOverride" (Json.Bool true)

let assert_nested_unknown_rejected name path =
  let value = proposal_value () in
  (match Serde.run Proposal.of_json value with
   | Ok _ -> ()
   | Error e -> fail "valid nested proposal wire format failed: %s" e);
  let value = update_path path insert_unknown value in
  check ("accepted unknown " ^ name ^ " field") (Result.is_error (Serde.run Proposal.of_json value))

let cognition_proposal_rejects_unknown_draft_fields () = assert_nested_unknown_rejected "draft" [ K "drafts"; I 0 ]

let cognition_proposal_rejects_unknown_content_fields () =
  assert_nested_unknown_rejected "content" [ K "drafts"; I 0; K "content" ]

let cognition_proposal_rejects_unknown_entity_fields () =
  assert_nested_unknown_rejected "entity" [ K "drafts"; I 0; K "entities"; I 0 ]

let cognition_proposal_rejects_unknown_plan_fields () = assert_nested_unknown_rejected "plan" [ K "plan" ]

let cognition_proposal_rejects_unknown_step_fields () =
  assert_nested_unknown_rejected "step" [ K "plan"; K "steps"; I 0; K "Supersede" ]

let cognition_proposal_rejects_unknown_provenance_fields () =
  assert_nested_unknown_rejected "provenance" [ K "drafts"; I 0; K "provenance" ]

let tests =
  [ ("cognition_proposal_rejects_unknown_draft_fields", cognition_proposal_rejects_unknown_draft_fields);
    ("cognition_proposal_rejects_unknown_content_fields", cognition_proposal_rejects_unknown_content_fields);
    ("cognition_proposal_rejects_unknown_entity_fields", cognition_proposal_rejects_unknown_entity_fields);
    ("cognition_proposal_rejects_unknown_plan_fields", cognition_proposal_rejects_unknown_plan_fields);
    ("cognition_proposal_rejects_unknown_step_fields", cognition_proposal_rejects_unknown_step_fields);
    ("cognition_proposal_rejects_unknown_provenance_fields", cognition_proposal_rejects_unknown_provenance_fields) ]
