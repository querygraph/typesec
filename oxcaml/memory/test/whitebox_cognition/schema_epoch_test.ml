(* `cognition/tests/schema_epoch.rs`. *)

open Typesec
open Check
open Fixture

let construction_only () =
  Proposal.create ~job_id:"job-construction-only" ~input_snapshot:(digest "snapshot")
    ~source_digest:(digest "source manifest") ~algorithm:"marciana.test" ~algorithm_version:"1" ~source_ids:[ "mem-source" ]
    ~joined_label:Label.Internal

let every_serialized_proposal_requires_an_explicit_effect () =
  let f = create () in
  List.iter
    (fun p ->
      let encoded = remove_key "effect" (Proposal.to_json p) in
      expect_apply_err "missing effect" (Error.Serialization "invalid proposal JSON")
        (Apply.proposal_of_json_string (Json.to_string encoded)))
    [ construction_only (); no_change_proposal f ]

let bound_v1_v2_and_v3_wires_are_never_reinterpreted () =
  let f = create () in
  List.iter
    (fun schema ->
      let encoded = insert_key "schema_version" (Serde.uint_enc schema) (Proposal.to_json (no_change_proposal f)) in
      expect_apply_err "schema" (Error.Unsupported_schema schema) (Apply.proposal_of_json_string (Json.to_string encoded)))
    [ 1; 2; 3 ]

let unbound_v1_is_a_construction_state_not_a_supported_wire () =
  let p = construction_only () in
  let encoded = Json.to_string (Proposal.to_json p) in
  expect_apply_err "v1 wire" (Error.Unsupported_schema 1) (Apply.proposal_of_json_string encoded);
  ignore (digest_ok "construction digest" p)

let tests =
  [ ("every_serialized_proposal_requires_an_explicit_effect", every_serialized_proposal_requires_an_explicit_effect);
    ("bound_v1_v2_and_v3_wires_are_never_reinterpreted", bound_v1_v2_and_v3_wires_are_never_reinterpreted);
    ("unbound_v1_is_a_construction_state_not_a_supported_wire", unbound_v1_is_a_construction_state_not_a_supported_wire) ]
