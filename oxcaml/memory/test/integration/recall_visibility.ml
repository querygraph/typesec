(* tests/recall_visibility.rs: every read path applies the same visibility
   gate (purpose, validity, retention, quarantine) before any limit. *)

open Typesec
open Typesec_memory
open Common

let policy =
  "roles:\n  - name: reader\n    permissions: [read, read_sensitive, write]\n    resources: [\"memory/**\"]\nassignments:\n\
  \  - subject: \"agent:reader\"\n    roles: [reader]\n"

let cap perm space = mint perm (rbac policy) ~subject:"agent:reader" space

type seed = { support : Space.id; expired : Space.id }

let seed vault space =
  let write = cap Perm.write space in
  let now = Time.now () in
  let d ?provenance text = draft ?provenance text |> Record.with_entities [ Record.entity "shared" "test" ] in
  let remember x = ok "seed" (Vault.remember vault space write x) in
  ignore (remember (d "shared live"));
  let support = remember (d "shared support" |> Record.for_purposes [ "support" ]) in
  ignore (remember (d "shared future" |> Record.valid_from (Time.add_days now 1)));
  let expired = remember (d "shared expired" |> Record.expires_at (Time.add_days now (-1))) in
  ignore (remember (d ~provenance:Record.Model_text "shared quarantined"));
  { support; expired }

let ordinary_recall_applies_visibility_before_the_result_limit () =
  let space = Space.create "tenant:one" "ordinary" in
  let vault = in_memory_vault () in
  ignore (seed vault space);
  let read = cap Perm.read space in
  let hits, _ = ok "limited" (Vault.recall_at vault space read { Recall.all with limit = Some 1 } (ctx ()) Label.Sensitive) in
  Check.check "limit after visibility" (texts hits = [ "shared live" ]);
  let hits, _ = ok "support" (Vault.recall_at vault space read Recall.all (ctx ~purpose:"support" ()) Label.Sensitive) in
  Check.check "purpose" (texts hits = [ "shared live"; "shared support" ])

(* An in-memory store whose neighborhood is every id ever put, and whose
   reads can be made to fail. *)
let neighborhood_store () =
  let inner, _ = Store.in_memory () in
  let ids = ref [] and fail_reads = ref false in
  let store =
    Store.make
      ~put:(fun r -> ids := !ids @ [ Record.id r ]; inner.put r)
      ~get:(fun id -> if !fail_reads then Error (Error.Backend "read unavailable") else inner.get id)
      ~query:inner.query ~invalidate:inner.invalidate ~tombstone:inner.tombstone
      ~neighborhood:(fun _ _ -> Ok !ids)
      ()
  in
  (store, fail_reads)

let graph_and_semantic_reads_share_the_same_visibility_gate () =
  let graph_space = Space.create "tenant:one" "graph" in
  let store, fail_reads = neighborhood_store () in
  let graph = Vault.create store in
  ignore (seed graph graph_space);
  let graph_read = cap Perm.read graph_space in
  let context = ctx ~purpose:"support" () in
  let hits, _ = ok "graph" (Vault.recall_neighborhood graph graph_space graph_read "shared" 1 Label.Sensitive context) in
  Check.check "graph gate" (texts hits = [ "shared live"; "shared support" ]);
  fail_reads := true;
  (match Vault.recall_neighborhood graph graph_space graph_read "shared" 1 Label.Sensitive context with
   | Error (Error.Store (Error.Backend "read unavailable")) -> ()
   | _ -> Check.fail "expected the store read failure");
  let semantic_space = Space.create "tenant:one" "semantic" in
  let semantic = in_memory_vault () |> Vault.with_index (Index.keyword ()) in
  ignore (seed semantic semantic_space);
  let semantic_read = cap Perm.read semantic_space in
  let hits, _ = ok "semantic" (Vault.recall_semantic semantic semantic_space semantic_read "shared" 10 Label.Sensitive context) in
  Check.check "semantic gate" (texts hits = [ "shared live"; "shared support" ])

let direct_reveal_rechecks_purpose_and_retention () =
  let space = Space.create "tenant:one" "reveal" in
  let vault = in_memory_vault () in
  let seed = seed vault space in
  let reveal = cap Perm.read_sensitive space in
  let not_found name = function Error (Error.Not_found _) -> () | _ -> Check.fail "%s: expected NotFound" name in
  not_found "no purpose" (Vault.reveal vault space reveal seed.support (ctx ()));
  not_found "blank purpose" (Vault.reveal vault space reveal seed.support (ctx ~purpose:"  " ()));
  Check.eq_str "support" ~expected:"shared support"
    (ok "reveal" (Vault.reveal vault space reveal seed.support (ctx ~purpose:"support" ()))).text;
  not_found "expired" (Vault.reveal vault space reveal seed.expired (ctx ~purpose:"support" ()))

let tests =
  [ ("ordinary_recall_applies_visibility_before_the_result_limit", ordinary_recall_applies_visibility_before_the_result_limit);
    ("graph_and_semantic_reads_share_the_same_visibility_gate", graph_and_semantic_reads_share_the_same_visibility_gate);
    ("direct_reveal_rechecks_purpose_and_retention", direct_reveal_rechecks_purpose_and_retention) ]
