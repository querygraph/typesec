(* The umbrella libraries expose the same engines as the crates they
   gather: decide one request through each path. *)

let () =
  let yaml = "roles:\n  - name: r\n    permissions: [read]\n    resources: [\"docs/*\"]\nassignments:\n  - subject: s\n    roles: [r]\n" in
  let via_umbrella = Typesec_umbrella.Rbac.engine (Result.get_ok (Typesec_umbrella.Rbac.of_yaml yaml)) in
  let via_full = Typesec_umbrella_full.Rbac.engine (Result.get_ok (Typesec_umbrella_full.Rbac.of_yaml yaml)) in
  let decide e r = Typesec_umbrella.Policy.check e ~subject:"s" ~action:"read" ~resource:r Typesec_umbrella.Policy.empty_context in
  assert (decide via_umbrella "docs/a" = Typesec_umbrella.Policy.Allow);
  assert (decide via_full "secret/a" <> Typesec_umbrella.Policy.Allow);
  print_endline "umbrella tests passed"
