(* `cognition/tests/outcome_hardening.rs`. *)

open Check
open Fixture
module C = Cognition_types

let audit_with (o : C.outcome) f = { o with o_audit = f o.o_audit }

let set_oversized_affected_ids (o : C.outcome) =
  let affected = List.init (Limits.max_mutations + 1) (Printf.sprintf "mem-over-%05d") in
  { o with o_affected_ids = affected; o_audit = { o.o_audit with affected_ids = affected } }

let wrong_affected (o : C.outcome) =
  let affected = [ "mem-wrong" ] in
  { o with o_affected_ids = affected; o_audit = { o.o_audit with affected_ids = affected } }

(* The mutations both phases share, in the Rust order after "status". *)
let shared_identity_mutations : (string * (C.outcome -> C.outcome)) list =
  [ ("subject", fun o -> audit_with o (fun a -> { a with subject = "did:key:wrong-subject" }));
    ("purpose", fun o -> audit_with o (fun a -> { a with purpose = "wrong-purpose" }));
    ("proposal digest", fun o -> audit_with o (fun a -> { a with proposal_digest = digest "wrong proposal" }));
    ("binding audit digest", fun o -> audit_with o (fun a -> { a with binding_digest = digest "wrong binding" }));
    ("outcome effect", fun o -> { o with o_effect = C.No_change });
    ("audit effect", fun o -> audit_with o (fun a -> { a with effect_ = C.No_change }));
    ("matching no-change effects", fun o -> { (audit_with o (fun a -> { a with effect_ = C.No_change })) with o_effect = C.No_change });
    ("outcome affected IDs", fun o -> { o with o_affected_ids = [] });
    ("audit affected IDs", wrong_affected);
    ("oversized matching affected IDs", set_oversized_affected_ids);
    ("version transition", fun o -> { o with resulting_version = o.prior_version }) ]

let commit_timestamp = ("commit timestamp", fun (o : C.outcome) -> { o with committed_at = Time.add_nanos o.o_audit.prepared_at (-1) })

let preflight_rejects_tampered_commit_outcomes () =
  let mutations =
    [ ("status", fun (o : C.outcome) -> { o with status = C.Applied }) ]
    @ shared_identity_mutations
    @ [ ("version syntax", fun (o : C.outcome) -> { o with prior_version = " bad-version" });
        ("backend commit syntax", fun (o : C.outcome) -> { o with backend_commit_hash = "bad-commit\nforged" });
        commit_timestamp ]
  in
  eq_int "mutation count" ~expected:15 (List.length mutations);
  List.iter
    (fun (name, mutate) ->
      let f = create () in
      let p = proposal f in
      ignore (applied "initial commit" (apply f p));
      f.store.preflight_outcome_mutation <- Some mutate;
      expect_invalid_outcome ("accepted tampered " ^ name) (apply f p))
    mutations

let post_commit_rejects_tampered_commit_outcomes () =
  let mutations =
    shared_identity_mutations
    @ [ ("version syntax", fun (o : C.outcome) -> { o with resulting_version = "bad-version " });
        ("backend commit syntax", fun (o : C.outcome) -> { o with backend_commit_hash = "bad-commit\000forged" });
        commit_timestamp;
        ("prepared timestamp", fun o -> audit_with o (fun a -> { a with prepared_at = Time.add_seconds a.prepared_at 1 }));
        ("prepared policy decision", fun o -> audit_with o (fun a -> { a with policy_decision_id = "different-policy-decision" })) ]
  in
  eq_int "mutation count" ~expected:16 (List.length mutations);
  List.iter
    (fun (name, mutate) ->
      let f = create () in
      f.store.commit_outcome_mutation <- Some mutate;
      expect_invalid_outcome ("accepted tampered " ^ name) (apply f (proposal f)))
    mutations

let post_commit_accepts_an_exact_already_applied_race_result () =
  let f = create () in
  f.store.commit_outcome_mutation <- Some (fun o -> { o with status = C.Already_applied });
  let outcome = applied "exact race outcome" (apply f (proposal f)) in
  check "status" (outcome.status = C.Already_applied)

let tests =
  [ ("preflight_rejects_tampered_commit_outcomes", preflight_rejects_tampered_commit_outcomes);
    ("post_commit_rejects_tampered_commit_outcomes", post_commit_rejects_tampered_commit_outcomes);
    ("post_commit_accepts_an_exact_already_applied_race_result", post_commit_accepts_an_exact_already_applied_race_result) ]
