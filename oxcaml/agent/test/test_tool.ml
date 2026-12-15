(* crates/typesec-agent/src/tool/tests.rs. *)

open Typesec
open Typesec_agent
open Test_harness
open Fixtures

let no_op _ = Ok ()
let gmail_list = Resource.generic ~id:"Gmail.ListEmails" ~kind:"tool"

let run () =
  test "protected_tool_invokes_with_capability" (fun () ->
      let agent = authed allow_all in
      let cap = get_ok "cap" (Secure_agent.request_capability agent Perm.execute gmail_list) in
      let tool = Tool.create Perm.execute ~name:"gmail.list" ~description:"List email messages" gmail_list no_op in
      eq_str "permission" (Tool.spec tool).required_permission "execute";
      get_ok "tool runs" (Tool.invoke tool agent cap));
  test "protected_tool_rejects_capability_for_other_resource" (fun () ->
      let agent = authed allow_all in
      let cap = get_ok "cap" (Secure_agent.request_capability agent Perm.execute gmail_list) in
      let tool =
        Tool.create Perm.execute ~name:"gmail.delete" ~description:"Delete an email message"
          (Resource.generic ~id:"Gmail.DeleteEmail" ~kind:"tool") no_op
      in
      match Tool.invoke tool agent cap with
      | Error (Executor.Capability_mismatch reason) -> check "names cap resource" (contains ~sub:"Gmail.ListEmails" reason)
      | _ -> fail "expected mismatch");
  test "registry_lists_and_invokes_registered_tools" (fun () ->
      let agent = authed allow_all in
      let cap = get_ok "cap" (Secure_agent.request_capability agent Perm.execute gmail_list) in
      let registry = Tool.Registry.create () in
      Tool.Registry.register registry (Tool.create Perm.execute ~name:"gmail.list" ~description:"List email messages" gmail_list no_op);
      let specs = Tool.Registry.list_specs registry in
      eq_int "one spec" (List.length specs) 1;
      eq_str "name" (List.hd specs).name "gmail.list";
      eq_str "permission" (Option.get (Tool.Registry.spec registry "gmail.list")).required_permission "execute";
      get_ok "registry invoke" (Tool.Registry.invoke registry "gmail.list" agent (Tool.pack Resource.generic_kind cap)));
  test "registry_rejects_wrong_capability_type_and_unknown_tool" (fun () ->
      let agent = authed allow_all in
      let read_cap = get_ok "cap" (Secure_agent.request_capability agent Perm.read gmail_list) in
      let registry = Tool.Registry.create () in
      Tool.Registry.register registry (Tool.create Perm.execute ~name:"gmail.list" ~description:"List email messages" gmail_list no_op);
      (match Tool.Registry.invoke registry "gmail.list" agent (Tool.pack Resource.generic_kind read_cap) with
      | Error (Executor.Capability_mismatch reason) ->
          eq_str "reason" reason "tool 'gmail.list' requires Capability<execute, GenericResource>"
      | _ -> fail "expected mismatch");
      match Tool.Registry.invoke registry "missing" agent (Tool.pack Resource.generic_kind read_cap) with
      | Error (Executor.Unknown_tool "missing") -> ()
      | _ -> fail "expected UnknownTool");
  test "registry_rejects_wrong_resource_type" (fun () ->
      let agent = authed allow_all in
      let module K = struct type report end in
      let report_kind : K.report Resource.kind = Resource.new_kind "Report" in
      let report = Resource.make report_kind "Gmail.ListEmails" in
      let cap = get_ok "cap" (Secure_agent.request_capability agent Perm.execute report) in
      let registry = Tool.Registry.create () in
      Tool.Registry.register registry (Tool.create Perm.execute ~name:"gmail.list" ~description:"" gmail_list no_op);
      check "resource type differs"
        (match Tool.Registry.invoke registry "gmail.list" agent (Tool.pack report_kind cap) with
        | Error (Executor.Capability_mismatch _) -> true
        | _ -> false));
  test "registry_replaces_same_name" (fun () ->
      let registry = Tool.Registry.create () in
      Tool.Registry.register registry (Tool.create Perm.execute ~name:"t" ~description:"first" gmail_list no_op);
      Tool.Registry.register registry (Tool.create Perm.read ~name:"t" ~description:"second" gmail_list no_op);
      eq_int "one" (List.length (Tool.Registry.list_specs registry)) 1;
      eq_str "replaced" (Option.get (Tool.Registry.spec registry "t")).description "second")
