(* # RBAC Agent Example

   The OxCaml port of examples/rbac_agent.rs: type-level security
   enforcement with RBAC policies.

   Run with:
     opam exec --switch 5.4.0+ox -- dune exec examples/rbac_agent/rbac_agent.exe

   ## What this shows

   1. Typestate: the agent starts as [Typestate.unauthenticated Secure_agent.t]
      and becomes [Typestate.authenticated Secure_agent.t] via
      [authenticate_unverified] for the demo path. Only authenticated agents
      can request capabilities.

   2. Compile-time enforcement: [Secure_agent.execute] requires a
      [('p, 'r) Capability.t]. If you remove the capability request and try
      to call [execute], you get a type error, not a runtime failure.

   3. Runtime RBAC checking: the [data-pipeline] agent can read reports but
      not write them. The capability request for write returns an error.

   4. Labeled values: sensitive data can be transformed while opaque, then
      declassified only by an agent with [Perm.declassify].

   5. Audit trail: every policy decision goes through [Audit]. (Rust also
      logs via [tracing]; the OxCaml port has no tracing, so nothing is
      printed for it here.) *)

open Typesec
open Typesec_agent

let policy =
  {|
roles:
  - name: analyst
    permissions: [read, read_sensitive]
    resources: ["reports/*", "metrics/*"]
  - name: privacy_reviewer
    permissions: [read, read_sensitive, declassify]
    resources: ["reports/*"]
  - name: engineer
    permissions: [read, write, execute]
    resources: ["code/*", "infra/*"]
  - name: admin
    inherits: [analyst, engineer]
    permissions: [read, write, delete, delegate]
    resources: ["*"]

assignments:
  - subject: "agent:data-pipeline"
    roles: [analyst]
  - subject: "agent:privacy-reviewer"
    roles: [privacy_reviewer]
  - subject: "agent:deploy-bot"
    roles: [engineer]
  - subject: "agent:superadmin"
    roles: [admin]
|}

let expect what = function Ok v -> v | Error _ -> failwith what
let cap_err = Capability.error_to_string

let authenticate engine ~subject ~token =
  Secure_agent.authenticate_unverified (Secure_agent.create engine) (Typestate.credentials ~subject ~token)
  |> expect "auth ok"

(* The summary is labeled Sensitive; [map] transforms it without revealing it. *)
let report_digest report =
  let sensitive_summary : (Secure_value.sensitive, string, Resource.generic) Secure_value.t =
    Secure_value.protect Secure_value.sensitive "revenue=42m; customer_count=1200" report
  in
  Secure_value.map (fun summary -> Printf.sprintf "len=%d" (String.length summary)) sensitive_summary

let declassify_digest cap digest =
  Secure_value.declassify Secure_value.sensitive_declassifiable cap digest
  |> expect "capability covers this resource" |> Secure_value.into_public

let () =
  print_string "=== typesec RBAC Agent Demo ===\n\n";

  (* Build the policy engine from YAML. *)
  let engine = Rbac.of_yaml policy |> expect "policy parse ok" |> Rbac.engine in

  (* -- Analyst agent ------------------------------------------------------ *)
  print_endline "--- agent:data-pipeline (role: analyst) ---";

  let agent = authenticate engine ~subject:"agent:data-pipeline" ~token:"token-abc" in
  let report = Resource.generic ~id:"reports/q1-2025" ~kind:"report" in

  (* Should succeed: analyst can read reports. *)
  (match Secure_agent.request_capability agent Perm.read report with
  | Ok cap ->
      Printf.printf "✓ Got capability: %s\n" (Capability.to_string cap);
      Secure_agent.execute agent cap report (fun r ->
          Printf.printf "  Action: reading report '%s'\n" (Resource.id r);
          Ok ())
      |> expect "execute ok"
  | Error e -> Printf.printf "✗ Denied (unexpected): %s\n" (cap_err e));

  (* Should fail: analyst cannot write reports. *)
  (match Secure_agent.request_capability agent Perm.write report with
  | Ok cap -> Printf.printf "✗ Got write cap (unexpected!): %s\n" (Capability.to_string cap)
  | Error e -> Printf.printf "✓ Write denied (expected): %s\n" (cap_err e));

  let digest = report_digest report in

  (* The analyst can transform the protected value above, but cannot
     declassify it. *)
  (match Secure_agent.request_capability agent Perm.declassify report with
  | Ok cap -> Printf.printf "✗ Analyst declassified digest unexpectedly: %s\n" (declassify_digest cap digest)
  | Error e -> Printf.printf "✓ Declassify denied for analyst (expected): %s\n" (cap_err e));

  print_newline ();

  (* -- Privacy reviewer agent -------------------------------------------- *)
  print_endline "--- agent:privacy-reviewer (role: privacy_reviewer) ---";

  let reviewer = authenticate engine ~subject:"agent:privacy-reviewer" ~token:"token-review" in
  let digest = report_digest report in

  (match Secure_agent.request_capability reviewer Perm.declassify report with
  | Ok cap -> Printf.printf "✓ Declassified approved digest: %s\n" (declassify_digest cap digest)
  | Error e -> Printf.printf "✗ Declassify denied unexpectedly: %s\n" (cap_err e));

  print_newline ();

  (* -- Engineer agent ----------------------------------------------------- *)
  print_endline "--- agent:deploy-bot (role: engineer) ---";

  let agent2 = authenticate engine ~subject:"agent:deploy-bot" ~token:"token-xyz" in
  let code_file = Resource.generic ~id:"code/deploy.sh" ~kind:"code" in

  (* Engineer can write code. *)
  (match Secure_agent.request_capability agent2 Perm.write code_file with
  | Ok cap ->
      Printf.printf "✓ Got write capability: %s\n" (Capability.to_string cap);
      Secure_agent.execute agent2 cap code_file (fun r ->
          Printf.printf "  Action: writing to '%s'\n" (Resource.id r);
          Ok ())
      |> expect "execute ok"
  | Error e -> Printf.printf "✗ Denied (unexpected): %s\n" (cap_err e));

  (* Engineer cannot access reports. *)
  (match Secure_agent.request_capability agent2 Perm.read report with
  | Ok cap -> Printf.printf "✗ Got report read cap (unexpected!): %s\n" (Capability.to_string cap)
  | Error e -> Printf.printf "✓ Report read denied (expected): %s\n" (cap_err e));

  print_newline ();

  (* -- Admin agent -------------------------------------------------------- *)
  print_endline "--- agent:superadmin (role: admin, inherits analyst + engineer) ---";

  let agent3 = authenticate engine ~subject:"agent:superadmin" ~token:"token-admin" in

  (* Admin inherits everything. *)
  List.iter
    (fun resource ->
      match Secure_agent.request_capability agent3 Perm.write resource with
      | Ok cap -> Printf.printf "✓ Admin write cap: %s\n" (Capability.to_string cap)
      | Error e -> Printf.printf "✗ Admin write denied: %s\n" (cap_err e))
    [
      Resource.generic ~id:"reports/q1-2025" ~kind:"report";
      Resource.generic ~id:"code/main.rs" ~kind:"code";
      Resource.generic ~id:"anything/at/all" ~kind:"misc";
    ];

  print_endline "\n=== Demo complete ==="

(* -- Compile-time safety note ----------------------------------------------

   Try uncommenting this block. It won't type-check because there's no
   [(_, Resource.generic) Capability.t] in scope, and [Capability.t] is
   abstract (capability.mli), so none can be built by hand:

   let no_cap_for_me = Resource.generic ~id:"secure/data" ~kind:"secret" in
   Secure_agent.execute agent
     (* ??? *)  (* <- what would you put here? There's no cap to give! *)
     no_cap_for_me
     (fun _ -> Ok ())

   Likewise an unauthenticated agent is rejected: passing
   [Secure_agent.create engine] to [request_capability] is a type error
   ([`Unauthenticated] is not [`Authenticated]). *)
