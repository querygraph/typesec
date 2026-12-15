(* # ODRL Agent Example

   The OxCaml port of examples/odrl_agent.rs: ODRL policy enforcement with
   runtime constraints.

   Run with:
     opam exec --switch 5.4.0+ox -- dune exec examples/odrl_agent/odrl_agent.exe

   ## What this shows

   1. Constraint evaluation: permissions carry conditions like
      [purpose=analytics] and [dateTime < 2099-01-01]. The engine evaluates
      these at runtime.

   2. Prohibition supremacy: even if a permission rule matches, a
      prohibition on the same action takes precedence. The [exfiltrate]
      prohibition can never be overridden by any permission.

   3. Delegation: when no ODRL rule matches, the engine returns [Delegate].
      In a composed setup (ODRL + RBAC fallback), the RBAC engine is tried
      next.

   4. Audit trail: every decision (permit/prohibit/delegate) goes through
      [Audit]. (Rust also logs via [tracing]; the port has none.) *)

open Typesec
open Typesec_agent

let policy =
  {|
policies:
  - uid: "policy:ai-agent-analytics"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:summarizer"
        action: read
        target: "asset:customer-data"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "analytics"
          - leftOperand: dateTime
            operator: lt
            rightOperand: "2099-01-01T00:00:00Z"

      - type: permission
        assigner: "org:acme"
        assignee: "agent:summarizer"
        action: "ai:infer"
        target: "asset:customer-data"
        constraints:
          - leftOperand: purpose
            operator: isPartOf
            rightOperand: "analytics, audit, reporting"

      - type: prohibition
        assignee: "agent:summarizer"
        action: exfiltrate
        target: "asset:customer-data"
|}

let expect what = function Ok v -> v | Error _ -> failwith what
let cap_err = Capability.error_to_string

(* The summarizer agent, authenticated against the ODRL policy alone. *)
let summarizer () =
  let engine = Odrl.of_yaml policy |> expect "parse ok" |> Odrl.engine in
  Secure_agent.authenticate_unverified (Secure_agent.create engine)
    (Typestate.credentials ~subject:"agent:summarizer" ~token:"tok")
  |> expect "auth"

(* Mint options carrying the request's purpose. The purpose travels with
   each capability request: it is what the ODRL constraints are evaluated
   against when the capability is minted. *)
let for_purpose purpose : Capability.options =
  { Capability.default_options with context = Policy.with_purpose purpose Policy.empty_context }

let () =
  print_string "=== typesec ODRL Agent Demo ===\n\n";

  let customer_data = Resource.generic ~id:"customer-data" ~kind:"asset" in

  (* -- Scenario 1: correct purpose -> allowed ----------------------------- *)
  print_endline "--- Scenario 1: purpose=analytics (should be allowed) ---";
  (let agent = summarizer () in
   match Secure_agent.request_capability_with agent Perm.read customer_data (for_purpose "analytics") with
   | Ok cap ->
       Printf.printf "✓ Read allowed: %s\n" (Capability.to_string cap);
       Secure_agent.execute agent cap customer_data (fun r ->
           Printf.printf "  Action: summarising '%s'\n" (Resource.id r);
           Ok ())
       |> expect "execute"
   | Error e -> Printf.printf "✗ Unexpected denial: %s\n" (cap_err e));
  print_newline ();

  (* -- Scenario 2: wrong purpose -> no matching rule -> delegate ---------- *)
  print_endline "--- Scenario 2: purpose=billing (should delegate / deny) ---";
  (let agent = summarizer () in
   match Secure_agent.request_capability_with agent Perm.read customer_data (for_purpose "billing") with
   | Ok cap -> Printf.printf "✗ Unexpected cap: %s\n" (Capability.to_string cap)
   | Error e -> Printf.printf "✓ No cap (expected — wrong purpose): %s\n" (cap_err e));
  print_newline ();

  (* -- Scenario 3: AI inference with valid purpose ------------------------ *)
  print_endline "--- Scenario 3: ai:infer with purpose=audit (allowed via isPartOf) ---";
  (let agent = summarizer () in
   match Secure_agent.request_capability_with agent Perm.ai_infer customer_data (for_purpose "audit") with
   | Ok cap -> Printf.printf "✓ Inference allowed: %s\n" (Capability.to_string cap)
   | Error e -> Printf.printf "✗ Unexpected denial: %s\n" (cap_err e));
  print_newline ();

  (* -- Scenario 4: exfiltrate - always prohibited ------------------------- *)
  print_endline "--- Scenario 4: exfiltrate (unconditional prohibition) ---";
  (* Even with analytics purpose, exfiltration is prohibited. *)
  (let agent = summarizer () in
   match Secure_agent.request_capability_with agent Perm.ai_exfiltrate customer_data (for_purpose "analytics") with
   | Ok cap -> Printf.printf "✗ Exfiltration cap granted (SECURITY BUG!): %s\n" (Capability.to_string cap)
   | Error e -> Printf.printf "✓ Exfiltration denied (expected): %s\n" (cap_err e));
  print_newline ();

  (* -- Scenario 5: composed engine (ODRL + RBAC fallback) ----------------- *)
  print_endline "--- Scenario 5: ODRL + RBAC fallback composition ---";
  (let rbac_yaml =
     {|
roles:
  - name: reader
    permissions: [read]
    resources: ["customer-data"]
assignments:
  - subject: "agent:summarizer"
    roles: [reader]
|}
   in
   let rbac = Rbac.of_yaml rbac_yaml |> expect "rbac ok" |> Rbac.engine in

   (* ODRL with no purpose context -> will delegate for [read]. *)
   let odrl = Odrl.of_yaml policy |> expect "odrl ok" |> Odrl.engine in

   (* Compose: ODRL first, RBAC fallback. *)
   let composed =
     Secure_agent.builder () |> Secure_agent.with_composed_engine ~primary:odrl ~fallback:rbac |> Secure_agent.build
     |> expect "build"
   in
   let agent =
     Secure_agent.authenticate_unverified composed (Typestate.credentials ~subject:"agent:summarizer" ~token:"tok")
     |> expect "auth"
   in

   (* ODRL delegates (no purpose set), RBAC grants. *)
   match Secure_agent.request_capability agent Perm.read customer_data with
   | Ok cap -> Printf.printf "✓ RBAC fallback granted: %s\n" (Capability.to_string cap)
   | Error e -> Printf.printf "✗ Denied: %s\n" (cap_err e));

  print_endline "\n=== Demo complete ==="
