let () =
  Check.run "verified" [("memory decisions", Verified_test.decisions)];
  Check.run "basics" Basics_test.tests;
  Check.run "store" Store_test.tests;
  Check.run "extract" Extract_test.tests;
  Check.run "router" Router_test.tests;
  Check.run "golden" Golden_test.tests;
  Check.finish ()
