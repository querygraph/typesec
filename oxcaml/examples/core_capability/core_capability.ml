(* # Core capability example

   The OxCaml port of examples/core_capability.rs: the load-bearing idea of
   TypeSec with nothing but the core library ([typesec]): a custom policy
   engine, the single gated mint path, and a function that *demands* a
   capability. No agent, no YAML, no integrations: just the foundational
   loop.

   Run with:
     opam exec --switch 5.4.0+ox -- dune exec examples/core_capability/core_capability.exe

   ## What this shows

   1. The policy contract: one check returning [Allow | Deny | Delegate].
   2. The only mint path: [Capability.mint_capability] runs the engine and,
      only on [Allow], returns an unforgeable [Capability.t]. The type is
      abstract, so there is no public constructor; a denial yields an error,
      not a capability.
   3. Authority as a value: [write_report] takes a capability argument, so
      holding one in scope is the proof. It cannot be called otherwise.
   4. The audit trail for free: every decision flows through the installed
      audit sink, allow or deny. *)

open Typesec

(* A privileged action that can only be called with proof of write authority.

   There is no permission check inside: the [(Perm.write, _) Capability.t] in
   the signature is the proof. The type checker guarantees no caller reaches
   this function without one, and the only way to obtain one is a mint
   function. *)
let write_report (cap : (Perm.write, Resource.generic) Capability.t) (contents : string) =
  Printf.printf "    wrote to '%s': %s\n" (Capability.resource_id cap) contents

(* A tiny hand-written policy: [agent:writer] may [write] under [reports/]. *)
let report_policy : Policy.engine =
  Policy.of_fun (fun ~subject ~action ~resource _ctx ->
      if subject = "agent:writer" && action = "write" && String.starts_with ~prefix:"reports/" resource then
        Policy.Allow
      else Policy.Deny (Printf.sprintf "%s may not %s '%s'" subject action resource))

(* An audit sink that prints every decision, showing the trail the mint path
   emits automatically. Production sinks write to a log, queue, or database. *)
let printing_audit_sink (event : Audit.event) =
  Printf.printf "    [audit] subject=%s action=%s resource=%s -> %s\n" event.subject event.action event.resource
    (Policy.to_string event.result)

let () =
  Audit.set_sink printing_audit_sink;
  let engine = report_policy in

  print_string "=== typesec core capability demo ===\n\n";

  (* Allowed: the engine approves, a capability is minted, the action runs. *)
  print_endline "agent:writer requests CanWrite on reports/q1";
  let report = Resource.generic ~id:"reports/q1" ~kind:"report" in
  (match Capability.mint_capability Perm.write engine ~subject:"agent:writer" report with
  | Ok cap ->
      Printf.printf "  ✓ minted: %s\n" (Capability.to_string cap);
      write_report cap "revenue up 12%"
  | Error e -> Printf.printf "  ✗ unexpected denial: %s\n" (Capability.error_to_string e));

  print_newline ();

  (* Denied: no capability is produced, so [write_report] is simply
     unreachable for this resource. The denial is a typed error, not an
     exception. *)
  print_endline "agent:writer requests CanWrite on secrets/keys";
  let secrets = Resource.generic ~id:"secrets/keys" ~kind:"secret" in
  (match Capability.mint_capability Perm.write engine ~subject:"agent:writer" secrets with
  | Ok cap -> write_report cap "this should never happen"
  | Error e -> Printf.printf "  ✓ denied (expected): %s\n" (Capability.error_to_string e));

  print_endline "\n=== demo complete ==="

(* -- Compile-time safety note ----------------------------------------------

   [write_report] cannot be called without a [(Perm.write, _) Capability.t],
   and [Capability.t] is abstract in capability.mli: the mint functions above
   are the only way to obtain one. Uncommenting this will not type-check:

   let () = write_report (* ??? no capability exists to pass *) "forbidden"

   There is no constructor or record syntax to build a [Capability.t] by
   hand; the type checker rejects any other value with a type mismatch. *)
