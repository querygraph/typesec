let () =
  Check.run "vault/recall" Recall_tests.tests;
  Check.run "vault/lifecycle" Lifecycle_tests.tests;
  Check.run "vault/policy" Policy_tests.tests;
  Check.run "vault/index" Index_tests.tests;
  Check.finish ()
