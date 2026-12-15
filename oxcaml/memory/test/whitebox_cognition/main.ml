let () =
  Check.run "application" Application_test.tests;
  Check.run "audit_schema" Audit_schema_test.tests;
  Check.run "authorized_source_limits" Authorized_source_limits_test.tests;
  Check.run "governed_scope" Governed_scope_test.tests;
  Check.run "hardening" Hardening_test.tests;
  Check.run "limits_hardening" Limits_hardening_test.tests;
  Check.run "no_change" No_change_test.tests;
  Check.run "outcome_hardening" Outcome_hardening_test.tests;
  Check.run "prepared_commit" Prepared_commit_test.tests;
  Check.run "prepared_expansion_limits" Prepared_expansion_limits_test.tests;
  Check.run "schema_epoch" Schema_epoch_test.tests;
  Check.run "proposal_debug" Proposal_debug_test.tests;
  Check.run "wire_hardening" Wire_hardening_test.tests;
  Check.finish ()
