(* vault/tests.rs: semantic recall through the label gate, index repair. *)

open Typesec
open Fixture
module VT = Vault_types

let alice name = Space.create "user:alice" name

let semantic_recall_ranks_through_the_label_gate () =
  let space = alice "semantic" in
  let v = Vault.with_index (Index.keyword ()) (vault ()) in
  let write = cap Perm.write "agent:keeper" space and read = cap Perm.read "agent:keeper" space in
  let delete = cap Perm.delete "agent:keeper" space in
  ignore (ok "alice" (Vault.remember v space write (draft "Alice lives in Venice" Record.Operator)));
  let secret_id =
    ok "secret" (Vault.remember v space write (Record.with_label Label.Sensitive (draft "Venice safehouse address" Record.Operator)))
  in
  ignore (ok "bob" (Vault.remember v space write (draft "Bob likes tea" Record.Operator)));
  let hits, redacted = ok "internal" (Vault.recall_semantic v space read "venice" 10 Label.Internal ctx) in
  Check.check "one hit" (List.length hits = 1);
  Check.eq_str "hit" ~expected:"Alice lives in Venice" (List.hd hits).content.text;
  Check.check "no content oracle above the ceiling" (redacted = []);
  let hits, _ = ok "sensitive" (Vault.recall_semantic v space read "venice" 10 Label.Sensitive ctx) in
  Check.check "two hits" (List.length hits = 2);
  Check.check "secret ranked" (List.exists (fun (h : VT.recalled) -> h.id = secret_id) hits);
  ignore (ok "forget" (Lifecycle.forget v space delete (VT.Ids [ secret_id ])));
  let hits, _ = ok "after forget" (Vault.recall_semantic v space read "venice" 10 Label.Sensitive ctx) in
  Check.check "forgotten record no longer surfaces" (List.for_all (fun (h : VT.recalled) -> h.id <> secret_id) hits);
  match Vault.recall_semantic (vault ()) space read "venice" 10 Label.Internal ctx with
  | Error (Error.Store Error.Unsupported) -> ()
  | _ -> Check.fail "without an index semantic recall is Unsupported"

let failed_index_updates_are_repaired_from_id_only_outbox () =
  let inner = Index.keyword () in
  let failed = Atomic.make false in
  let fail_first : Index.t =
    { inner with
      index =
        (fun id label text ->
          if not (Atomic.exchange failed true) then Error (Index.Index_backend "transient") else inner.index id label text) }
  in
  let space = alice "repair" in
  let outbox = Index.in_memory_outbox () in
  let v = Vault.with_index_outbox outbox (Vault.with_index fail_first (vault ())) in
  let write = cap Perm.write "agent:keeper" space and read = cap Perm.read "agent:keeper" space in
  ignore (ok "remember" (Vault.remember v space write (draft "Venice repairable index" Record.Operator)));
  let pending () = match outbox.pending () with Ok p -> p | Error _ -> Check.fail "pending" in
  Check.check "one pending" (List.length (pending ()) = 1);
  Check.check "repaired one" (ok "repair" (Vault.repair_index v space write ctx) = 1);
  Check.check "outbox drained" (pending () = []);
  let hits, _ = ok "recall" (Vault.recall_semantic v space read "venice" 10 Label.Internal ctx) in
  Check.check "one hit" (List.length hits = 1)

let tests =
  [ ("semantic_recall_ranks_through_the_label_gate", semantic_recall_ranks_through_the_label_gate);
    ("failed_index_updates_are_repaired_from_id_only_outbox", failed_index_updates_are_repaired_from_id_only_outbox) ]
