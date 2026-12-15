let () =
  Check.run "basics" Basics_test.tests;
  Check.run "store" Store_test.tests;
  Check.run "extract" Extract_test.tests;
  Check.run "router" Router_test.tests;
  Check.run "golden" Golden_test.tests;
  Check.finish ()
