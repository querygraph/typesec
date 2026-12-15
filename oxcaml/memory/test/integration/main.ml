(* The crate's black-box integration tests (tests/*.rs), one suite per file. *)

let () =
  Check.run "cognition_input" Cognition_input.tests;
  Check.run "cognition_recovery" Cognition_recovery.tests;
  Check.run "governed_cognition_input" Governed_cognition_input.tests;
  Check.run "governed_consolidation" Governed_consolidation.tests;
  Check.run "governed_ingestion" Governed_ingestion.tests;
  Check.run "graph_recall" Graph_recall.tests;
  Check.run "recall_ids" Recall_ids.tests;
  Check.run "recall_visibility" Recall_visibility.tests;
  Check.run "write_integrity" Write_integrity.tests;
  Check.finish ()
