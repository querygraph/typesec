let () =
  Test_capability.run ();
  Test_policy.run ();
  Test_combinator.run ();
  Test_lattice.run ();
  Test_secure_value.run ();
  Test_typestate.run ();
  Test_misc.run ();
  Test_lean.run ();
  Test_harness.finish "typesec core"
