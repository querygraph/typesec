(* # Provider Integrations Example

   The OxCaml port of examples/provider_integrations.rs: how TypeSec can sit
   behind OAuth-oriented systems:

   1. JWT/OIDC claims grant fast org-wide permissions.
   2. WorkOS FGA grants precise app-resource permissions.
   3. Arcade-style tool authorization grants external SaaS tool execution.
   4. [Tool.t] refuses to run unless the matching typed capability exists.

   The example uses static (mocked) HTTP clients, so it runs without WorkOS
   or Arcade credentials and without network access, while exercising the
   same [Policy.engine] path used in production.

   Run with:
     opam exec --switch 5.4.0+ox -- dune exec examples/provider_integrations/provider_integrations.exe *)

open Typesec
open Typesec_agent
module I = Typesec_integrations

let expect what = function Ok v -> v | Error _ -> failwith what

let list_gmail_messages (resource : Resource.generic Resource.t) : (unit, Executor.task_error) result =
  Printf.printf "  Action: invoking protected external tool '%s'\n" (Resource.id resource);
  Ok ()

let () =
  print_string "=== typesec OAuth Provider Integration Demo ===\n\n";

  (* The WorkOS mock is keyed on the percent-encoded subject, as the engine
     encodes it into the URL path. *)
  let workos_http =
    I.Http.static_client
      [
        ( "https://api.workos.test/authorization/organization_memberships/user%40example.com/check",
          Json.obj [ ("authorized", Json.Bool true) ] );
      ]
  in
  let arcade_http =
    I.Http.static_client [ ("https://api.arcade.test/v1/tools/authorize", Json.obj [ ("status", Json.String "completed") ]) ]
  in

  let jwt_claims = I.Jwt.Claims_engine.from_permissions ~subject:"user@example.com" [ "read" ] in
  let workos = I.Workos.engine ~http:workos_http ~base_url:"https://api.workos.test" ~api_key:"sk_test" () in
  let arcade =
    I.Arcade.create ~http:arcade_http ~base_url:"https://api.arcade.test" ~api_key:"arc_test" ()
    |> I.Arcade.with_tool_mapping ~resource:"Gmail.ListEmails" ~tool:"Gmail.ListEmails"
    |> I.Arcade.engine
  in

  let engine =
    Combinator.builder () |> Combinator.add_engine jwt_claims |> Combinator.add_engine workos
    |> Combinator.add_engine arcade
    |> Combinator.with_strategy Combinator.Priority_order
    |> Combinator.build
  in

  let agent =
    Secure_agent.authenticate_unverified (Secure_agent.create engine)
      (Typestate.credentials ~subject:"user@example.com" ~token:"verified-oidc-token")
    |> expect "auth ok"
  in

  (* JWT claims path: the token already carries a broad read permission. *)
  let org = Resource.generic ~id:"org/acme" ~kind:"organization" in
  let org_read : (Perm.read, Resource.generic) Capability.t =
    Secure_agent.request_capability agent Perm.read org |> expect "jwt claim should grant read"
  in
  Printf.printf "✓ JWT claims minted capability: %s\n" (Capability.to_string org_read);

  (* WorkOS path: the JWT does not contain write, so the composed engine
     falls through to the mocked WorkOS FGA check for project/proj_123. *)
  let project = Resource.generic ~id:"project/proj_123" ~kind:"project" in
  let project_write : (Perm.write, Resource.generic) Capability.t =
    Secure_agent.request_capability agent Perm.write project |> expect "WorkOS FGA should grant project write"
  in
  Printf.printf "✓ WorkOS FGA minted capability: %s\n" (Capability.to_string project_write);

  (* Arcade path: WorkOS delegates because this is not a type/id app
     resource; the Arcade engine checks whether the user has authorized the
     Gmail tool. *)
  let gmail_resource = Resource.generic ~id:"Gmail.ListEmails" ~kind:"tool" in
  let gmail_execute : (Perm.execute, Resource.generic) Capability.t =
    Secure_agent.request_capability agent Perm.execute gmail_resource |> expect "Arcade tool auth should grant execute"
  in
  Printf.printf "✓ Arcade tool auth minted capability: %s\n" (Capability.to_string gmail_execute);

  (* [ProtectedTool::<CanExecute, _, _>]: invoking it needs a
     [(Perm.execute, Resource.generic) Capability.t]; passing [org_read]
     instead is a type error. *)
  let gmail_tool =
    Tool.create Perm.execute ~name:"gmail.list" ~description:"List Gmail messages through an authorized external tool"
      gmail_resource list_gmail_messages
  in

  Tool.invoke gmail_tool agent gmail_execute |> expect "protected tool should run";

  print_endline "\n=== Demo complete ==="
