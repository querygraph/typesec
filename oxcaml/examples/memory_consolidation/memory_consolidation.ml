(* The mem0-style extract → consolidate loop, gloved by capabilities.
   (OxCaml port of examples/memory_consolidation.rs)

   An [Extract.t] reads raw episodes and proposes drafts + a consolidation
   plan — but it is *untrusted*: nothing it produces is written until it
   passes back through the capability-gated vault, which applies labels,
   quarantine, and the SecLib join. This demo shows a fact being learned,
   then updated (superseded, not overwritten — the old fact survives as
   history).

   Run: [dune build @examples/memory_consolidation/all] on the 5.4.0+ox
   switch, then
   [_build/default/examples/memory_consolidation/memory_consolidation.exe]. *)

open Typesec
open Typesec_memory

let policy =
  {|
roles:
  - name: keeper
    permissions: [read, write]
    resources: ["memory/**"]
assignments:
  - subject: "agent:keeper"
    roles: [keeper]
|}

(* The Rust example [unwrap]s every fallible call. *)
let ok = function Ok v -> v | Error e -> failwith (Error.to_string e)
let ok_extract = function Ok v -> v | Error e -> failwith (Extract.error_to_string e)
let ok_cap = function Ok v -> v | Error e -> failwith (Capability.error_to_string e)

(* [vault.recall::<Internal>]: the clearance witness fixes the ceiling at
   the type level; only the four sealed levels have one. *)
let recall_internal vault space read ctx =
  ok (Vault.recall vault space read Recall.all ctx Label.internal)

let live_count vault space read ctx = List.length (recall_internal vault space read ctx).hits

let summaries vault space read ctx : Extract.summary list =
  List.map
    (fun (h : Recall.recalled) -> { Extract.id = h.id; gist = h.content.text })
    (recall_internal vault space read ctx).hits

(* Rust [{:?}] of a [Vec<&String>]; JSON string escaping equals Rust's
   [Debug] for these ASCII gists. *)
let debug_strings gists = "[" ^ String.concat ", " (List.map (fun g -> Json.to_string (Json.String g)) gists) ^ "]"

let () =
  let engine = match Rbac.of_yaml policy with Ok rbac -> Rbac.engine rbac | Error e -> failwith e in
  let space = Space.create "user:alice" "semantic" in
  (* The witness picks the permission: [write] is a
     [(Perm.write, Space.resource) Capability.t]; handing it to
     [Vault.recall] (which wants [Perm.read]) is a type error. *)
  let write : Perm.write Vault.cap =
    ok_cap
      (Capability.mint_for_id Perm.write engine Capability.default_options ~subject:"agent:keeper"
         ~resource:(Space.resource_id space))
  in
  let read : Perm.read Vault.cap =
    ok_cap
      (Capability.mint_for_id Perm.read engine Capability.default_options ~subject:"agent:keeper"
         ~resource:(Space.resource_id space))
  in

  let store, _count = Store.in_memory () in
  let vault = Vault.create store in
  let extractor = Extract.rule () in
  let ctx = Policy.empty_context in

  (* Turn one episode's extracted drafts into writes through the vault. *)
  let ingest vault episode =
    List.iter
      (fun draft -> ignore (ok (Vault.remember vault space write draft)))
      (ok_extract (extractor.extract episode []))
  in

  (* 1. Learn an initial fact. *)
  ingest vault (Extract.operator "Alice lives in Rome");
  Printf.printf "after episode 1: %d memory(ies)\n" (live_count vault space read ctx);

  (* 2. A new episode updates it. Build the summaries from what we know, let
        the extractor plan the supersede, and apply it through the vault. *)
  let existing = summaries vault space read ctx in
  let episode2 = Extract.operator "Alice lives in Venice" in
  let drafts = ok_extract (extractor.extract episode2 existing) in
  let plan = ok_extract (extractor.plan drafts existing) in
  if plan.steps = [] then
    (* No supersede matched (gists differ) — just add. *)
    List.iter (fun d -> ignore (ok (Vault.remember vault space write d))) drafts
  else begin
    let report = ok (Vault.consolidate vault space write plan) in
    Printf.printf "consolidated: %d invalidated, %d created\n" (List.length report.invalidated)
      (List.length report.created)
  end;

  (* 3. Live recall shows the current belief; the superseded fact survives as
        bi-temporal history (not returned by default). *)
  let live = summaries vault space read ctx in
  Printf.printf "live beliefs now: %s\n" (debug_strings (List.map (fun (s : Extract.summary) -> s.gist) live))
