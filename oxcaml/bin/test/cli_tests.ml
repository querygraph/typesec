let () =
  Test_engine_replay.run ();
  Test_mcp_gate.run ();
  Test_memory_serve.run ();
  Test_proxy.run ();
  Test_stream.run ();
  Test_clap.run ();
  Test_harness.finish "typesec cli"
