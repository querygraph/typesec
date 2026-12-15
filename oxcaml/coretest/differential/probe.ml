(* The OCaml side of the differential probe; keys and order mirror
   rust_probe/src/main.rs. *)

open Typesec
open Typesec_agent

let p k v = Printf.printf "%s\t%s\n" k (String.concat "\\n" (String.split_on_char '\n' v))
let fixed r = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> r)
let allow = fixed Policy.Allow
let deny r = fixed (Policy.Deny r)
let deleg = fixed (Policy.delegate "test" "abstain")
let ok = function Ok v -> v | Error _ -> failwith "unexpected Error"
let err = function Error e -> e | Ok _ -> failwith "unexpected Ok"

let rbac_yaml = {|
roles:
  - name: analyst
    permissions: [read, read_sensitive]
    resources: ["reports/*"]
  - name: writer
    permissions: [write]
    resources: ["data/*"]
  - name: negotiator
    permissions: [delegate, summarize]
    resources: ["conversation/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst, negotiator]
  - subject: "agent:writer"
    roles: [writer]
|}

let () =
  let rbac = Rbac.engine (ok (Rbac.of_yaml rbac_yaml)) in
  let r = Resource.generic ~id:"reports/q1" ~kind:"report" in
  let mint perm engine subject res : (_, Resource.generic) Capability.t = ok (Capability.mint_capability perm engine ~subject res) in
  p "cap.denied" (Capability.error_to_string (err (Capability.mint_capability Perm.write rbac ~subject:"agent:analyst" r)));
  p "cap.unhandled" (Capability.error_to_string (err (Capability.mint_capability Perm.read deleg ~subject:"s" r)));
  p "cap.engine_error" (Capability.error_to_string (Capability.Engine_error "join failed"));
  let cap = mint Perm.read rbac "agent:analyst" r in
  p "cap.display" (Capability.to_string cap);
  p "cap.id" (Capability.id_to_string (Capability.id cap));
  let epoch = Capability.Epoch.create () in
  let c2 = ok (Capability.mint_capability_with Perm.read rbac { Capability.default_options with revocation = Some epoch } ~subject:"agent:analyst" r) in
  Capability.Epoch.revoke_all epoch;
  Capability.Epoch.revoke_all epoch;
  p "cap.revoked" (Capability.use_error_to_string (err (Capability.ensure_active c2)));
  let list = Capability.Revocation_list.create () in
  let c3 = ok (Capability.mint_capability_with Perm.read rbac (Capability.with_revocation_list list Capability.default_options) ~subject:"agent:analyst" r) in
  Capability.Revocation_list.revoke list (Capability.id c3);
  p "cap.revoked_by_id" (Capability.use_error_to_string (err (Capability.ensure_active c3)));
  let sv = Secure_value.protect Secure_value.sensitive "ssn" (Resource.generic ~id:"customer/1" ~kind:"c") in
  p "sv.debug" (Secure_value.to_string sv);
  let other = mint Perm.read_sensitive allow "a" (Resource.generic ~id:"customer/2" ~kind:"c") in
  p "sv.mismatch" (Secure_value.error_to_string (err (Secure_value.reveal Secure_value.read_sensitive_sensitive other sv)));
  let pubv = Secure_value.protect Secure_value.public 1 (Resource.generic ~id:"customer/2" ~kind:"c") in
  p "sv.zip" (Secure_value.zip_error_to_string (err (Secure_value.zip Secure_value.Sensitive_public sv pubv)));
  p "sv.authority.public" (Secure_value.read_authority Secure_value.public);
  p "sv.authority.internal" (Secure_value.read_authority Secure_value.internal);
  p "sv.authority.sensitive" (Secure_value.read_authority Secure_value.sensitive);
  p "sv.authority.secret" (Secure_value.read_authority Secure_value.secret);
  let a = Typestate.create allow in
  p "ts.unauth_debug" (Typestate.to_string a);
  p "ts.empty_subject" (Typestate.error_to_string (err (Typestate.authenticate_unverified a (Typestate.credentials ~subject:"" ~token:"t"))));
  p "ts.empty_token" (Typestate.error_to_string (err (Typestate.authenticate_unverified (Typestate.create allow) (Typestate.credentials ~subject:"s" ~token:""))));
  p "ts.creds_debug" (Typestate.credentials_to_string (Typestate.credentials ~subject:"agent:x" ~token:"secret"));
  p "ts.token_debug" (Typestate.Token.to_string (Typestate.Token.create "secret"));
  p "ts.cap_error" (Typestate.error_to_string (Typestate.Capability Capability.Unhandled_delegation));
  p "ts.auth_debug" (Typestate.to_string (ok (Typestate.authenticate_unverified (Typestate.create allow) (Typestate.credentials ~subject:"agent:x" ~token:"t"))));
  let comb name s engines =
    let e = List.fold_left (fun b e -> Combinator.add_engine e b) (Combinator.builder ()) engines |> Combinator.with_strategy s |> Combinator.build in
    p ("comb." ^ name) (Policy.to_string (Policy.check e ~subject:"s" ~action:"read" ~resource:"r" Policy.empty_context))
  in
  comb "all" Combinator.Allow_if_all [ deny "a"; allow; deny "b" ];
  comb "any" Combinator.Allow_if_any [ deny "a"; deny "b"; deleg ];
  comb "deny" Combinator.Deny_overrides [ allow; deny "a"; deny "b" ];
  comb "prio" Combinator.Priority_order [ deleg; deny "x"; allow ];
  comb "none" Combinator.Priority_order [ deleg ];
  comb "empty" Combinator.Allow_if_all [];
  let lat = Lattice.engine rbac in
  List.iter
    (fun (s, a, res) -> p (Printf.sprintf "lattice.%s.%s" s a) (Policy.to_string (Policy.check lat ~subject:s ~action:a ~resource:res Policy.empty_context)))
    [ ("agent:writer", "read", "data/x"); ("agent:writer", "delete", "data/x"); ("agent:analyst", "read_internal", "reports/q1"); ("agent:analyst", "write", "reports/q1") ];
  p "fallback" (Policy.to_string (Policy.check rbac ~subject:"nobody" ~action:"read" ~resource:"x" Policy.empty_context));
  let agent = ok (Secure_agent.authenticate_unverified (Secure_agent.create rbac) (Typestate.credentials ~subject:"agent:analyst" ~token:"t")) in
  p "agent.debug" (Secure_agent.to_string agent);
  let cap = ok (Secure_agent.request_capability agent Perm.read r) in
  let task e = Executor.task_error_to_string (err e) in
  p "task.resource" (task (Secure_agent.execute agent cap (Resource.generic ~id:"reports/q2" ~kind:"report") (fun _ -> Ok ())));
  let other = ok (Secure_agent.authenticate_unverified (Secure_agent.create allow) (Typestate.credentials ~subject:"agent:other" ~token:"t")) in
  p "task.subject" (task (Secure_agent.execute other cap r (fun _ -> Ok ())));
  let short = ok (Secure_agent.request_capability_with agent Perm.read r { Capability.default_options with revocation = Some epoch }) in
  Capability.Epoch.revoke_all epoch;
  p "task.revoked" (task (Secure_agent.execute agent short r (fun _ -> Ok ())));
  let reg = Tool.Registry.create () in
  Tool.Registry.register reg (Tool.create Perm.execute ~name:"t" ~description:"d" r (fun _ -> Ok ()));
  p "task.registry" (task (Tool.Registry.invoke reg "t" agent (Tool.pack Resource.generic_kind cap)));
  p "task.unknown" (task (Tool.Registry.invoke reg "nope" agent (Tool.pack Resource.generic_kind cap)));
  p "task.failed" (Executor.task_error_to_string (Executor.Action_failed "boom"));
  p "builder.none" (err (Secure_agent.build (Secure_agent.builder ())));
  List.iter
    (fun (name, scopes, subject) ->
      let c = Conversation.(propose "agent:worker" |> with_purpose "support" |> request_consent scopes) in
      match Conversation.grant_via c rbac ~subject with
      | Ok c -> p ("conv." ^ name) (Conversation.to_string c ^ "|" ^ Capability.to_string (Conversation.consent c))
      | Error (c, e) -> p ("conv." ^ name) (Conversation.to_string c ^ "|" ^ Capability.error_to_string e))
    [ ("ok", [ "summarize" ], "agent:analyst"); ("scope", [ "summarize"; "wipe" ], "agent:analyst");
      ("stranger", [ "summarize" ], "agent:x"); ("noscope", [], "agent:x") ];
  let guard = Tool_guard.create rbac in
  Tool_guard.bind guard (Tool_guard.binding ~tool:"read_report" ~action:"read" ~resource:"reports/q1");
  let denied = Tool_guard.check guard ~subject:"agent:writer" (Interop.request ~call_id:"7" "read_report" (Json.Object [])) Policy.empty_context in
  p "interop.taint" (Interop.taint_error_to_string (err (Interop.protect_output Secure_value.sensitive denied 1)));
  p "interop.mcp_echo" (Json.to_string (Option.get (Interop.mcp_denial_with_id denied (Json.String "x"))));
  let b = Option.get (Interop.pydantic_binding_from_metadata "t" (ok (Json.parse {|{"typesec_required_permission": "read", "typesec_resource_id": "r"}|}))) in
  p "interop.pydantic" (Printf.sprintf "%s|%s|%s" b.tool b.action b.resource);
  let allowed = Tool_guard.check guard ~subject:"agent:analyst" (Interop.request "read_report" (Json.Object [])) Policy.empty_context in
  p "interop.protected" (Secure_value.to_string (ok (Interop.protect_output Secure_value.secret allowed 1)));
  p "audit.ts" (Audit.format_timestamp 1765700000.1239);
  let w = mint Perm.write rbac "agent:writer" (Resource.generic ~id:"data/x" ~kind:"d") in
  p "cap.weakened" (Capability.to_string (Capability.weaken Perm.write_read Perm.read w));
  p "cognition" (Json.to_string (Cognition.to_json Cognition.No_change))
