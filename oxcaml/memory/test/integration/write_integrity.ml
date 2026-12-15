(* tests/write_integrity.rs: a consolidation summary keeps its sources'
   restrictions, invalidation history is never rewritten, and [forget]
   never reports a failed erasure as success. *)

open Typesec
open Typesec_memory
open Common

let policy =
  "roles:\n  - name: keeper\n    permissions: [read, write, delete]\n    resources: [\"memory/**\"]\nassignments:\n\
  \  - subject: \"agent:keeper\"\n    roles: [keeper]\n"

let setup () =
  let space = Space.create "user:alice" "notes" in
  let write = mint Perm.write (rbac policy) ~subject:"agent:keeper" space in
  (in_memory_vault (), space, write)

let summarize superseded = Recall.then_ (Recall.Supersede { superseded; replacement = draft "summary" }) Recall.empty_plan

let summary_inherits_quarantine_purposes_and_retention () =
  let vault, space, write = setup () in
  let soon = Time.add_days (Time.now ()) 1 in
  let a = ok "a" (Vault.remember vault space write (draft ~provenance:Record.Model_text "untrusted")) in
  let b =
    ok "b"
      (Vault.remember vault space write
         (draft "support note" |> Record.for_purposes [ "support"; "billing" ] |> Record.expires_at soon))
  in
  let c = ok "c" (Vault.remember vault space write (draft "billing note" |> Record.for_purposes [ "billing" ])) in
  let report = ok "consolidate" (Vault.consolidate vault space write (summarize [ a; b; c ])) in
  let summary = get_record (Vault.store vault) (List.hd report.created) in
  Check.check "summary of quarantined text is quarantined" (Record.quarantined summary);
  Check.check "purposes" (Record.purposes summary = [ "billing" ]);
  Check.check "retention" (Record.expires_at_of summary = Some soon)

let disjoint_source_purposes_are_refused () =
  let vault, space, write = setup () in
  let a = ok "a" (Vault.remember vault space write (draft "a" |> Record.for_purposes [ "support" ])) in
  let b = ok "b" (Vault.remember vault space write (draft "b" |> Record.for_purposes [ "analytics" ])) in
  match Vault.consolidate vault space write (summarize [ a; b ]) with
  | Error Error.Disjoint_source_purposes -> ()
  | _ -> Check.fail "expected DisjointSourcePurposes"

let invalidation_history_is_not_rewritten () =
  let vault, space, write = setup () in
  let id = ok "remember" (Vault.remember vault space write (draft "fact")) in
  let invalidate = Recall.then_ (Recall.Invalidate { ids = [ id ] }) Recall.empty_plan in
  ignore (ok "invalidate" (Vault.consolidate vault space write invalidate));
  let first = Record.invalid_at (get_record (Vault.store vault) id) in
  Check.check "invalidated" (first <> None);
  List.iter
    (fun plan ->
      match Vault.consolidate vault space write plan with
      | Error (Error.Already_invalidated _) -> ()
      | _ -> Check.fail "expected AlreadyInvalidated")
    [ invalidate; summarize [ id ] ];
  (* The store itself also keeps the first timestamp. *)
  Check.ok "store invalidate" ((Vault.store vault).invalidate id (Time.add_days (Time.now ()) 9));
  Check.check "first invalid_at kept" (Record.invalid_at (get_record (Vault.store vault) id) = first)

(* A backend that is down. *)
let down_store () =
  let down _ = Error (Error.Backend "down") in
  Store.make ~put:down ~get:down ~query:down ~invalidate:(fun _ _ -> Error (Error.Backend "down")) ~tombstone:down ()

let forget_reports_store_failures () =
  let space = Space.create "user:alice" "notes" in
  let delete = mint Perm.delete (rbac policy) ~subject:"agent:keeper" space in
  let vault = Vault.create (down_store ()) in
  match Vault.forget vault space delete (Recall.Ids [ "mem-1" ]) with
  | Error (Error.Store _) -> ()
  | _ -> Check.fail "expected a store error"

let tests =
  [ ("summary_inherits_quarantine_purposes_and_retention", summary_inherits_quarantine_purposes_and_retention);
    ("disjoint_source_purposes_are_refused", disjoint_source_purposes_are_refused);
    ("invalidation_history_is_not_rewritten", invalidation_history_is_not_rewritten);
    ("forget_reports_store_failures", forget_reports_store_failures) ]
