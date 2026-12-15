let () =
  Check.run "decision" Decision_tests.tests;
  Check.run "semantic" Semantic_tests.tests;
  Check.run "cognition_construction" Cognition_tests_construction.tests;
  Check.run "cognition_wire" Cognition_tests_wire.tests;
  Check.run "time" Time_tests.tests;
  Check.finish ()
