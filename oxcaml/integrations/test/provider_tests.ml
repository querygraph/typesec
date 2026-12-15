(* The Rust workos/tests.rs, arcade/tests.rs and
   tests/provider_composition.rs. *)

open Typesec
open Typesec_integrations
module Th = Th

let check e ~subject ~action ~resource = Policy.check e ~subject ~action ~resource Policy.empty_context
let deny_with pred = function Policy.Deny r -> pred r | _ -> false
let is_deny = deny_with (fun _ -> true)
let is_delegate = function Policy.Delegate _ -> true | _ -> false
let contains ~sub s = Utf8.contains ~haystack:s ~needle:sub
let workos_url = "https://api.workos.test/authorization/organization_memberships/om_1/check"
let workos responses = Workos.engine ~http:(Typesec_http.static_client responses) ~base_url:"https://api.workos.test" ~api_key:"sk_test" ()

let workos_tests () =
  (match Workos.Resource.parse "project/proj_123" with
   | Some r -> Th.eq "slug" ~expected:"project" r.resource_type_slug; Th.eq "id" ~expected:"proj_123" r.resource_external_id
   | None -> Th.fail "parse" "none");
  Th.check "colon form" (Workos.Resource.parse "doc:1" <> None);
  Th.check "empty half" (Workos.Resource.parse "/x" = None && Workos.Resource.parse "x:" = None);
  let auth b = [ (workos_url, Json.obj [ ("authorized", Json.Bool b) ]) ] in
  Th.check "allows" (check (workos (auth true)) ~subject:"om_1" ~action:"edit" ~resource:"project/proj_123" = Policy.Allow);
  (match check (workos (auth false)) ~subject:"om_1" ~action:"edit" ~resource:"project/proj_123" with
   | Policy.Deny r -> Th.eq "deny text" ~expected:"WorkOS denied 'om_1' permission 'edit' on 'project/proj_123'" r
   | _ -> Th.fail "denies" "not denied");
  (match check (workos []) ~subject:"om_1" ~action:"edit" ~resource:"badresource" with
   | Policy.Delegate d -> Th.eq "delegate" ~expected:"workos: resource 'badresource' is not formatted as type/id" (Policy.delegation_to_string d)
   | _ -> Th.fail "unparseable resource" "not delegated");
  Th.check "transport error denies"
    (deny_with (fun r -> contains ~sub:"fail" (String.lowercase_ascii r)) (check (workos []) ~subject:"om_1" ~action:"edit" ~resource:"project/proj_123"));
  (match check (workos [ (workos_url, Json.obj [ ("unexpected", Json.Bool true) ]) ]) ~subject:"om_1" ~action:"edit" ~resource:"project/proj_123" with
   | Policy.Deny r -> Th.eq "parse error" ~expected:"WorkOS response parse error: missing field `authorized`" r
   | _ -> Th.fail "parse error" "not denied");
  (* Regression: the subject is one encoded path segment. *)
  let hostile = "om_1/../../evil?authorized=true#" in
  let raw = Printf.sprintf "https://api.workos.test/authorization/organization_memberships/%s/check" hostile in
  Th.check "hostile subject denied" (is_deny (check (workos [ (raw, Json.obj [ ("authorized", Json.Bool true) ]) ]) ~subject:hostile ~action:"edit" ~resource:"project/proj_123"));
  Th.eq "encoded" ~expected:"om_1%2F..%2F..%2Fevil%3Fauthorized%3Dtrue%23" (Workos.encode_path_segment hostile);
  Th.eq "dotdot" ~expected:"%2E%2E" (Workos.encode_path_segment "..");
  Th.eq "dot" ~expected:"%2E" (Workos.encode_path_segment ".");
  Th.eq "unreserved" ~expected:"om_01H-x.y~z" (Workos.encode_path_segment "om_01H-x.y~z");
  Th.eq "utf8 bytes" ~expected:"%C3%A9" (Workos.encode_path_segment "\xc3\xa9");
  Th.eq "permission slug passthrough" ~expected:"doc:share" (Workos.permission_slug "doc:share" "project")

let arcade_url = "https://api.arcade.test/v1/tools/authorize"

let arcade ?(map = true) responses =
  let t = Arcade.create ~http:(Typesec_http.static_client responses) ~base_url:"https://api.arcade.test" ~api_key:"arc_test" () in
  Arcade.engine (if map then Arcade.with_tool_mapping ~resource:"gmail/list" ~tool:"Gmail.ListEmails" t else t)

let arcade_tests () =
  let status s = [ (arcade_url, Json.obj [ ("status", Json.String s) ]) ] in
  Th.check "completed allows" (check (arcade (status "completed")) ~subject:"user@example.com" ~action:"execute" ~resource:"gmail/list" = Policy.Allow);
  (match check (arcade [ (arcade_url, Json.obj [ ("status", Json.String "pending"); ("url", Json.String "https://authorize.example") ]) ])
           ~subject:"user@example.com" ~action:"execute" ~resource:"gmail/list" with
   | Policy.Deny r -> Th.eq "pending" ~expected:"Arcade authorization for tool 'Gmail.ListEmails' is 'pending'; authorize at https://authorize.example" r
   | _ -> Th.fail "pending" "not denied");
  Th.check "unhandled action delegates" (is_delegate (check (arcade []) ~subject:"u" ~action:"delete" ~resource:"gmail/list"));
  Th.check "unmapped resource delegates" (is_delegate (check (arcade ~map:false []) ~subject:"u" ~action:"execute" ~resource:"unknown/tool"));
  Th.check "dotted resource is a tool name" (check (arcade ~map:false (status "completed")) ~subject:"u" ~action:"read" ~resource:"Gmail.Send" = Policy.Allow);
  Th.check "transport error denies"
    (deny_with (fun r -> contains ~sub:"fail" (String.lowercase_ascii r)) (check (arcade []) ~subject:"u" ~action:"execute" ~resource:"gmail/list"));
  (match check (arcade [ (arcade_url, Json.obj [ ("unexpected", Json.Bool true) ]) ]) ~subject:"u" ~action:"execute" ~resource:"gmail/list" with
   | Policy.Deny r -> Th.eq "parse error" ~expected:"Arcade response parse error: missing field `status`" r
   | _ -> Th.fail "parse error" "not denied")

let composition_tests () =
  let url = "https://api.workos.test/authorization/organization_memberships/om_123/check" in
  let http, requests = Typesec_http.recording_client [ (url, Json.obj [ ("authorized", Json.Bool true) ]) ] in
  let e = Workos.engine ~http ~base_url:"https://api.workos.test" ~api_key:"sk_test" () in
  Th.check "workos allow" (check e ~subject:"om_123" ~action:"edit" ~resource:"project/proj_123" = Policy.Allow);
  (match requests () with
   | [ r ] ->
       Th.eq "method" ~expected:"POST" r.meth;
       Th.eq "url" ~expected:url r.url;
       Th.check "bearer" (r.headers = [ ("Authorization", "Bearer sk_test") ]);
       Th.eq "body" ~expected:{|{"permission_slug":"project:edit","resource_external_id":"proj_123","resource_type_slug":"project"}|}
         (Json.to_string (Option.get r.body))
   | _ -> Th.fail "workos requests" "expected one");
  let url = "https://api.arcade.test/v1/tools/authorize" in
  let http, requests = Typesec_http.recording_client [ (url, Json.obj [ ("status", Json.String "completed") ]) ] in
  let e = Arcade.engine (Arcade.with_tool_mapping ~resource:"gmail/list" ~tool:"Gmail.ListEmails" (Arcade.create ~http ~base_url:"https://api.arcade.test/" ~api_key:"arc_test" ())) in
  Th.check "arcade allow" (check e ~subject:"user@example.com" ~action:"execute" ~resource:"gmail/list" = Policy.Allow);
  (match requests () with
   | [ r ] ->
       Th.eq "arcade url (trailing slash trimmed)" ~expected:url r.url;
       Th.eq "arcade body" ~expected:{|{"tool_name":"Gmail.ListEmails","user_id":"user@example.com"}|} (Json.to_string (Option.get r.body))
   | _ -> Th.fail "arcade requests" "expected one");
  (* JWT claims delegate to WorkOS before a capability is minted. *)
  let workos_e = workos [ ("https://api.workos.test/authorization/organization_memberships/om_123/check", Json.obj [ ("authorized", Json.Bool true) ]) ] in
  let jwt = Jwt.Claims_engine.from_permissions ~subject:"om_123" [ "org:view" ] in
  let engine = Combinator.(builder () |> add_engine jwt |> add_engine workos_e |> with_strategy Priority_order |> build) in
  let project = Resource.generic ~id:"project/proj_123" ~kind:"project" in
  (match Capability.mint_capability Perm.write engine ~subject:"om_123" project with
   | Ok cap -> Th.eq "cap subject" ~expected:"om_123" (Capability.subject cap); Th.eq "cap resource" ~expected:"project/proj_123" (Capability.resource_id cap)
   | Error e -> Th.fail "jwt->workos mint" (Capability.error_to_string e));
  let arcade_e = arcade [ (arcade_url, Json.obj [ ("status", Json.String "completed") ]) ] in
  let tool = Resource.generic ~id:"gmail/list" ~kind:"tool" in
  match Capability.mint_capability Perm.execute arcade_e ~subject:"user@example.com" tool with
  | Ok cap -> Th.eq "execute" ~expected:"execute" (Capability.permission_name cap); Th.eq "tool" ~expected:"gmail/list" (Capability.resource_id cap)
  | Error e -> Th.fail "arcade mint" (Capability.error_to_string e)

let run () = workos_tests (); arcade_tests (); composition_tests ()
