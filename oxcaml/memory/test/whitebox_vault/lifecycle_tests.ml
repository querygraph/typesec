(* vault/tests.rs: consolidation, forgetting, retention, attenuation. *)

open Typesec
open Fixture
module VT = Vault_types

let alice name = Space.create "user:alice" name

let supersede ids text =
  VT.then_ (VT.Supersede { superseded = ids; replacement = Record.with_label Label.Public (draft text Record.Operator) }) VT.empty_plan

let consolidation_join_raises_summary_label () =
  let space = alice "semantic" and v = vault () in
  let write = cap Perm.write "agent:keeper" space and read = cap Perm.read "agent:keeper" space in
  let p = ok "p" (Vault.remember v space write (Record.with_label Label.Public (draft "likes coffee" Record.Operator))) in
  let s = ok "s" (Vault.remember v space write (Record.with_label Label.Sensitive (draft "medical note" Record.Operator))) in
  let report = ok "consolidate" (Lifecycle.consolidate v space write (supersede [ p; s ] "health & lifestyle summary")) in
  Check.check "invalidated 2" (List.length report.invalidated = 2);
  Check.check "created 1" (List.length report.created = 1);
  let r = ok "recall" (Vault.recall v space read VT.all ctx Label.public) in
  Check.check "summary hidden" (r.hits = []);
  Check.check "summary is Sensitive, redacted at Public" (List.length r.redacted = 1)

let forget_is_destructive_and_scoped () =
  let space = alice "profile" and v = vault () in
  let write = cap Perm.write "agent:keeper" space and read = cap Perm.read "agent:keeper" space in
  let delete = cap Perm.delete "agent:keeper" space in
  let id = ok "remember" (Vault.remember v space write (draft "forget me" Record.Operator)) in
  let tomb = ok "forget" (Lifecycle.forget v space delete (VT.Ids [ id ])) in
  Check.check "forgotten" (tomb.forgotten = [ id ]);
  let r = ok "recall" (Vault.recall v space read VT.all ctx Label.sensitive) in
  Check.check "forgotten record is gone" (r.hits = [])

let retention_reaper_forgets_expired_records () =
  let space = alice "episodic" and v = vault () in
  let write = cap Perm.write "agent:keeper" space and delete = cap Perm.delete "agent:keeper" space in
  let read = cap Perm.read "agent:keeper" space in
  let past = Time.ymd_hms 2020 1 1 0 0 0 in
  ignore (ok "ephemeral" (Vault.remember v space write (Record.expires_at past (draft "ephemeral" Record.Operator))));
  ignore (ok "durable" (Vault.remember v space write (draft "durable" Record.Operator)));
  let tomb = ok "reap" (Lifecycle.reap_expired v space delete (Time.now ())) in
  Check.check "only the expired record is reaped" (List.length tomb.forgotten = 1);
  let r = ok "recall" (Vault.recall v space read VT.all ctx Label.sensitive) in
  Check.check "one left" (List.length r.hits = 1);
  Check.eq_str "durable" ~expected:"durable" (List.hd r.hits).content.text

let attenuated_delegation_hands_a_weaker_shorter_capability () =
  let space = alice "profile" and v = vault () in
  let planner_write = cap Perm.write "agent:keeper" space in
  ignore (ok "remember" (Vault.remember v space planner_write (draft "shared fact" Record.Operator)));
  let planner_read = cap Perm.read "agent:keeper" space in
  let delegated = Capability.attenuated planner_read ~max_remaining:300.0 in
  let r = ok "recall" (Vault.recall v space delegated VT.all ctx Label.sensitive) in
  Check.check "sub-agent reads with the attenuated cap" (List.length r.hits = 1);
  Check.check "shorter lease" (Capability.expires_at delegated <= Capability.expires_at planner_read)

(* A store counting apply_batch calls: consolidation emits one batch. *)
let consolidation_batches_all_writes_atomically () =
  let inner, _ = Store.in_memory () in
  let batches = ref 0 in
  let store =
    Store.make ~put:inner.put ~get:inner.get ~query:inner.query ~invalidate:inner.invalidate ~tombstone:inner.tombstone
      ~apply_batch:(fun ops ->
        incr batches;
        List.fold_left
          (fun acc op ->
            Result.bind acc (fun () ->
                match op with Store.Put r -> inner.put r | Store.Invalidate { id; at } -> inner.invalidate id at))
          (Ok ()) ops)
      ()
  in
  let space = alice "semantic" and v = Vault.create store in
  let write = cap Perm.write "agent:keeper" space and read = cap Perm.read "agent:keeper" space in
  let a = ok "a" (Vault.remember v space write (Record.with_label Label.Public (draft "likes coffee" Record.Operator))) in
  let b = ok "b" (Vault.remember v space write (Record.with_label Label.Sensitive (draft "medical note" Record.Operator))) in
  let report = ok "consolidate" (Lifecycle.consolidate v space write (supersede [ a; b ] "health summary")) in
  Check.check "invalidated 2" (List.length report.invalidated = 2);
  Check.check "created 1" (List.length report.created = 1);
  Check.check "one atomic batch, not 3 store calls" (!batches = 1);
  let r = ok "recall" (Vault.recall v space read VT.all ctx Label.public) in
  Check.check "hidden" (r.hits = []);
  Check.check "redacted" (List.length r.redacted = 1)

let tests =
  [ ("consolidation_join_raises_summary_label", consolidation_join_raises_summary_label);
    ("forget_is_destructive_and_scoped", forget_is_destructive_and_scoped);
    ("retention_reaper_forgets_expired_records", retention_reaper_forgets_expired_records);
    ("attenuated_delegation_hands_a_weaker_shorter_capability", attenuated_delegation_hands_a_weaker_shorter_capability);
    ("consolidation_batches_all_writes_atomically", consolidation_batches_all_writes_atomically) ]
