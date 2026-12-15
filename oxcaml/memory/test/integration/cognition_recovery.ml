(* tests/cognition_recovery.rs (+ cognition_recovery/no_change.rs):
   proposal-free recovery of a completed cognition outcome. *)

open Typesec
open Typesec_memory
open Recovery_support

let unavailable name = function
  | Error (Error.Cognition_recovery Error.Unavailable) -> ()
  | Error e -> Check.fail "%s: expected Unavailable, got %s" name (Error.to_string e)
  | Ok _ -> Check.fail "%s: expected Unavailable, got an outcome" name

let recovered name r = Check.ok ~to_string:Error.to_string name r

let response_loss_recovery_is_proposal_free_and_idempotent () =
  let f = fixture () in
  Check.check "one authority call" (!(f.authority_calls) = 1);
  let first = recovered "first recovery" (recover f) in
  let second = recovered "idempotent recovery" (recover f) in
  Check.check "idempotent" (first = second);
  Check.check "already applied" (first.status = Already_applied);
  Check.check "recovery must not reapply" (fst (counts f.store) = 1);
  Check.check "historical recovery must not rerun mutation authority" (!(f.authority_calls) = 1)

let malformed_or_denied_requests_never_reach_the_store () =
  let f = fixture () in
  let before = snd (counts f.store) in
  let unchanged name = Check.check (name ^ ": store untouched") (snd (counts f.store) = before) in
  let no_policy = Vault.create_transactional f.commit_store in
  (match Vault.recover_cognition_outcome no_policy f.space f.write ~job_id ~proposal_digest:f.proposal_digest f.context with
   | Error (Error.Cognition_recovery Error.Recovery_policy_unavailable) -> ()
   | _ -> Check.fail "expected PolicyUnavailable");
  unchanged "no policy";
  List.iter
    (fun (job, digest_value, context) ->
      (match Vault.recover_cognition_outcome (vault f) f.space f.write ~job_id:job ~proposal_digest:digest_value context with
       | Error (Error.Cognition_recovery Error.Invalid_request) -> ()
       | _ -> Check.fail "expected InvalidRequest for %S" job);
      unchanged "invalid request")
    [ (" job-response-loss", f.proposal_digest, f.context);
      (job_id, "sha256:" ^ String.make 64 'A', f.context);
      (job_id, f.proposal_digest, Common.ctx ~purpose:" research" ()) ];
  (match
     Vault.recover_cognition_outcome (vault f) f.space f.write ~job_id ~proposal_digest:f.proposal_digest
       (Common.ctx ~purpose:"support" ())
   with
   | Error (Error.Policy_denied _) -> ()
   | _ -> Check.fail "expected PolicyDenied");
  unchanged "wrong purpose";
  let other_space = Space.create "tenant:acme" "other" in
  (match Vault.recover_cognition_outcome (vault f) other_space f.write ~job_id ~proposal_digest:f.proposal_digest f.context with
   | Error (Error.Space_mismatch _) -> ()
   | _ -> Check.fail "expected SpaceMismatch");
  unchanged "other space"

let expired_and_revoked_capabilities_never_reach_the_store () =
  let f = fixture () in
  let before = snd (counts f.store) in
  let expired = Common.mint Perm.write f.policy ~context:f.context ~ttl:0. ~subject f.space in
  (match Vault.recover_cognition_outcome (vault f) f.space expired ~job_id ~proposal_digest:f.proposal_digest f.context with
   | Error (Error.Capability Capability.Expired) -> ()
   | _ -> Check.fail "expected Expired");
  Check.check "expired: store untouched" (snd (counts f.store) = before);
  let revocations = Capability.Revocation_list.create () in
  let revoked =
    match
      Capability.mint_for_id Perm.write f.policy
        (Capability.with_revocation_list revocations { Capability.default_options with context = f.context })
        ~subject ~resource:(Space.resource_id f.space)
    with
    | Ok c -> c
    | Error e -> Check.fail "policy-minted revocable capability: %s" (Capability.error_to_string e)
  in
  Capability.Revocation_list.revoke revocations (Capability.id revoked);
  (match Vault.recover_cognition_outcome (vault f) f.space revoked ~job_id ~proposal_digest:f.proposal_digest f.context with
   | Error (Error.Capability (Capability.Revoked_by_id _)) -> ()
   | _ -> Check.fail "expected RevokedById");
  Check.check "revoked: store untouched" (snd (counts f.store) = before)

let tampered_recovered_evidence_fails_closed () =
  let f = fixture () in
  let baseline = outcome f.store f.key in
  let audit (o : Cognition.outcome) g = { o with o_audit = g o.o_audit } in
  let mutations : (string * (Cognition.outcome -> Cognition.outcome)) list =
    [ ("job", fun o -> audit o (fun a -> { a with operation_id = "other-job" }));
      ("space", fun o -> audit o (fun a -> { a with space_id = "memory/other" }));
      ("proposal", fun o -> audit o (fun a -> { a with proposal_digest = Common.digest "other" }));
      ("subject", fun o -> audit o (fun a -> { a with subject = other_subject }));
      ("purpose", fun o -> audit o (fun a -> { a with purpose = "support" }));
      ("binding digest", fun o -> audit o (fun a -> { a with binding_digest = "bad" }));
      ("outcome effect", fun o -> { o with o_effect = No_change });
      ("audit effect", fun o -> audit o (fun a -> { a with effect_ = No_change }));
      ("matching no-change effects", fun o -> audit { o with o_effect = No_change } (fun a -> { a with effect_ = No_change }));
      ("legacy audit schema", fun o -> audit o (fun a -> { a with schema_version = Cognition.audit_schema_version - 1 }));
      ("future audit schema", fun o -> audit o (fun a -> { a with schema_version = a.schema_version + 1 }));
      ("snapshot syntax", fun o -> audit o (fun a -> { a with snapshot_digest = "bad" }));
      ("grant substituted for snapshot", fun o -> audit o (fun a -> { a with snapshot_digest = a.governed_scan_digest }));
      ("policy decision", fun o -> audit o (fun a -> { a with policy_decision_id = " decision " }));
      ("authority time", fun o -> audit o (fun a -> { a with authority_revalidated_at = Time.add_nanos a.prepared_at 1 }));
      ("affected ids", fun o -> { o with o_affected_ids = o.o_affected_ids @ [ "mem-extra" ] });
      ( "affected id order",
        fun o ->
          let ids = [ "mem-z"; "mem-a" ] in
          audit { o with o_affected_ids = ids } (fun a -> { a with affected_ids = ids }) );
      ("backend commit", fun o -> { o with backend_commit_hash = " backend " });
      ("version transition", fun o -> { o with resulting_version = o.prior_version });
      ("commit time", fun o -> { o with committed_at = Time.add_nanos o.o_audit.prepared_at (-1) }) ]
  in
  List.iter
    (fun (name, mutate) ->
      replace_outcome f.store f.key (mutate baseline);
      unavailable name (recover f))
    mutations;
  replace_outcome f.store f.key baseline;
  force_recovery_status f.store (Some Applied);
  unavailable "applied status" (recover f)

let absence_conflicts_cross_subjects_and_adapter_errors_are_indistinguishable () =
  let f = fixture () in
  let v = vault f in
  let recover_with ?(cap = f.write) ?(job = job_id) ?(digest = f.proposal_digest) () =
    Vault.recover_cognition_outcome v f.space cap ~job_id:job ~proposal_digest:digest f.context
  in
  let absent = recover_with ~job:"job-absent" () in
  let conflict = recover_with ~digest:(Common.digest "different proposal") () in
  let other = capability Perm.write f.policy other_subject f.space f.context in
  let cross_subject = recover_with ~cap:other () in
  fail_recovery f.store true;
  let adapter = recover_with () in
  List.iter
    (fun (name, r) ->
      unavailable name r;
      let e = Check.err name r in
      Check.eq_str name ~expected:"completed cognition outcome is unavailable" (Error.to_string e);
      Check.check (name ^ ": no adapter secret") (not (Check.contains ~haystack:(Error.to_string e) ~needle:"adapter secret")))
    [ ("absent", absent); ("conflict", conflict); ("cross subject", cross_subject); ("adapter", adapter) ]

(* cognition_recovery/no_change.rs *)
let proposal_free_recovery_preserves_no_change_effect () =
  let f = fixture_no_change () in
  let first = recovered "recover no-change outcome" (recover f) in
  let second = recovered "repeat no-change recovery" (recover f) in
  Check.check "idempotent" (first = second);
  Check.check "already applied" (first.status = Already_applied);
  Check.check "outcome effect" (first.o_effect = No_change);
  Check.check "audit effect" (first.o_audit.effect_ = No_change);
  Check.check "no affected ids" (first.o_affected_ids = []);
  Check.eq_str "versions" ~expected:first.prior_version first.resulting_version;
  Check.check "recovery must not reapply" (fst (counts f.store) = 1);
  Check.check "one authority call" (!(f.authority_calls) = 1)

let tests =
  [ ("response_loss_recovery_is_proposal_free_and_idempotent", response_loss_recovery_is_proposal_free_and_idempotent);
    ("malformed_or_denied_requests_never_reach_the_store", malformed_or_denied_requests_never_reach_the_store);
    ("expired_and_revoked_capabilities_never_reach_the_store", expired_and_revoked_capabilities_never_reach_the_store);
    ("tampered_recovered_evidence_fails_closed", tampered_recovered_evidence_fails_closed);
    ( "absence_conflicts_cross_subjects_and_adapter_errors_are_indistinguishable",
      absence_conflicts_cross_subjects_and_adapter_errors_are_indistinguishable );
    ("proposal_free_recovery_preserves_no_change_effect", proposal_free_recovery_preserves_no_change_effect) ]
