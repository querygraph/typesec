let () =
  Jwt_tests.run ();
  Provider_tests.run ();
  Misc_tests.run ();
  Serde_tests.run ();
  Th.finish "typesec_integrations tests"
