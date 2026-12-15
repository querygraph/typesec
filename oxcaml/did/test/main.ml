let () =
  Check.run "crypto_replay" Crypto_tests.tests;
  Check.run "auth_v2" Auth_v2_tests.tests;
  Check.run "demo_ollama" Demo_tests.tests;
  Check.run "ed25519" Ed25519_tests.tests;
  Check.run "typedid" Typedid_tests.tests;
  Check.finish ()
