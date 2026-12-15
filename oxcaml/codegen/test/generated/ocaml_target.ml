(* The OCaml generator's output (generated from ../golden/*.yaml by the dune
   rules here) compiles, satisfies Typesec_role.S, carries the same flattened
   lists as the Rust generator, and keeps odd strings intact. *)

let failures = ref 0
let check name cond = if not cond then (incr failures; Printf.printf "FAIL %s\n%!" name)

module _ : Typesec_role.S = Rbac_example_roles.Analyst
module _ : Typesec_role.S = Odd_names_roles.DeployBot

(* the witnesses are the sealed permissions themselves *)
let (_ : Typesec.Perm.read_sensitive Typesec.Perm.t) = Rbac_example_roles.Analyst.Grants.read_sensitive
let (_ : Typesec.Perm.ai_exfiltrate Typesec.Perm.t) = Odd_names_roles.DeployBot.Grants.ai_exfiltrate
let (_ : Typesec.Perm.read_secret Typesec.Perm.t) = Odd_names_roles.Root.Grants.read_secret

let () =
  let open Rbac_example_roles in
  (* same lists as golden/rbac-example.rs, the Rust generator's output *)
  check "analyst perms" (Analyst.permission_names = [ "read"; "read_sensitive" ]);
  check "analyst res" (Analyst.resource_patterns = [ "dashboards/*"; "metrics/*"; "reports/*" ]);
  check "engineer perms" (Engineer.permission_names = [ "execute"; "read"; "write" ]);
  check "all" (List.length all = 4);
  List.iter (fun r -> check ("round trip " ^ name r) (of_name (name r) = Some r)) all;
  check "unknown" (of_name "nobody" = None);
  check "witness name" (Typesec.Perm.name Analyst.Grants.read_sensitive = "read_sensitive");
  let open Odd_names_roles in
  check "odd names" (List.map name all = [ "data_analyst"; "deploy-bot"; "Root" ]);
  check "odd strings"
    (DataAnalyst.resource_patterns = List.sort compare [ "reports/*)"; "q\"uote"; "back\\slash"; "{|quoted|}"; "new\nline"; "caf\xc3\xa9/*" ]);
  check "inherited" (List.mem "custom_perm" Root.permission_names && List.mem "ai:infer" DeployBot.permission_names);
  check "empty policy" (Empty_roles.all = []);
  if !failures > 0 then (Printf.printf "%d failures\n" !failures; exit 1) else print_endline "ocaml target tests passed"
