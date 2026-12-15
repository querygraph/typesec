(* tests/governed_ingestion.rs: governed writes bind the exact request,
   authorize before verifying, and never persist the evidence. *)

open Typesec
open Typesec_memory
open Common

let policy =
  "roles:\n  - name: writer\n    permissions: [write]\n    resources: [\"memory/**\"]\nassignments:\n\
  \  - subject: \"agent:ingester\"\n    roles: [writer]\n"

type seen = { scope : string; subject : string; space_id : string; context : Policy.context; evidence : string; draft_digest : string }

(* [RecordingVerifier]: counts and records every call; may always fail. *)
let recording ?(fail = false) () =
  let calls = ref 0 and seen = ref [] in
  let verify (v : Governed.verification) =
    incr calls;
    seen :=
      !seen
      @ [ { scope = Scope.to_string v.scope; subject = v.subject; space_id = v.space_id; context = v.context;
            evidence = v.evidence; draft_digest = v.draft_digest } ];
    if fail then Error Error.Governed_unavailable else Ok ()
  in
  ({ Governed.verify }, calls, seen)

let deny_policy : Policy.engine =
  { check_with_context = (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.Deny "test denial with private detail") }

let exact_draft_verifier allowed : Governed.verifier =
  { verify = (fun v -> if v.draft_digest = allowed then Ok () else Error Error.Governed_unavailable) }

let fixture () =
  let space = Space.create "tenant:one" "governed" in
  let capability = mint Perm.write (rbac policy) ~subject:"agent:ingester" space in
  let scope = Result.get_ok (Scope.of_digest ("sha256:" ^ String.make 64 'a')) in
  (space, capability, scope)

let draft text = Common.draft text |> Record.for_purposes [ "research" ]

let unavailable name = function
  | Error (Error.Governed_source_verification Error.Governed_unavailable) -> ()
  | _ -> Check.fail "%s: expected GovernedSourceVerification(Unavailable)" name

let governed_ingestion_binds_exact_request_without_persisting_evidence () =
  let space, capability, scope = fixture () in
  let verifier, _, seen = recording () in
  let vault = in_memory_vault () |> Vault.with_governed_source_verifier verifier in
  let context = { Policy.purpose = Some "research"; custom = [ ("catalogSnapshot", "snapshot-42") ] } in
  let evidence = "provider-proof-never-persist" in
  let id = ok "remember_governed" (Vault.remember_governed vault space capability (draft "protected governed fact") scope evidence context) in
  Check.check "one call" (List.length !seen = 1);
  let s = List.hd !seen in
  Check.eq_str "scope" ~expected:(Scope.to_string scope) s.scope;
  Check.eq_str "subject" ~expected:"agent:ingester" s.subject;
  Check.eq_str "space" ~expected:(Space.resource_id space) s.space_id;
  Check.check "context" (s.context = context);
  Check.eq_str "evidence" ~expected:evidence s.evidence;
  Check.check "digest prefix" (String.starts_with ~prefix:"sha256:" s.draft_digest);
  Check.check "digest length" (String.length s.draft_digest = 71);
  Check.check "digest hides content" (not (Check.contains ~haystack:s.draft_digest ~needle:"protected governed fact"));
  let stored = get_record (Vault.store vault) id in
  Check.check "scope stored" (Record.governed_source_scope stored = Some scope);
  let encoded = Json.to_string (Record.stored_to_json stored) in
  Check.check "scope encoded" (Check.contains ~haystack:encoded ~needle:(Scope.to_string scope));
  Check.check "evidence not persisted" (not (Check.contains ~haystack:encoded ~needle:"provider-proof-never-persist"))

let authorization_and_evidence_budget_precede_verifier_work () =
  let space, capability, scope = fixture () in
  let verifier, calls, _ = recording () in
  let denied, denied_len = in_memory_vault_len () in
  let denied = denied |> Vault.with_policy deny_policy |> Vault.with_governed_source_verifier verifier in
  let context = ctx ~purpose:"research" () in
  (match Vault.remember_governed denied space capability (draft "denied") scope "evidence" context with
   | Error (Error.Policy_denied _) -> ()
   | _ -> Check.fail "expected PolicyDenied");
  Check.check "no verifier call" (!calls = 0);
  Check.check "denied store empty" (denied_len () = 0);
  let bounded, bounded_len = in_memory_vault_len () in
  let bounded = Vault.with_governed_source_verifier verifier bounded in
  let oversized = String.make (Governed.max_evidence_bytes + 1) '\000' in
  unavailable "oversized" (Vault.remember_governed bounded space capability (draft "oversized") scope oversized context);
  Check.check "no verifier call for oversized" (!calls = 0);
  Check.check "bounded store empty" (bounded_len () = 0)

let verifier_failure_is_fixed_and_leaves_no_write () =
  let space, capability, scope = fixture () in
  let unconfigured, unconfigured_len = in_memory_vault_len () in
  let e =
    Check.err "unconfigured"
      (Vault.remember_governed unconfigured space capability (draft "must not persist without a verifier") scope
         "provider-private-diagnostic" (ctx ()))
  in
  Check.eq_str "message" ~expected:"governed source verification is unavailable" (Error.to_string e);
  Check.check "unconfigured store empty" (unconfigured_len () = 0);
  let verifier, calls, _ = recording ~fail:true () in
  let vault, len = in_memory_vault_len () in
  let vault = Vault.with_governed_source_verifier verifier vault in
  let e =
    Check.err "failing"
      (Vault.remember_governed vault space capability (draft "must not persist") scope "provider-private-diagnostic" (ctx ()))
  in
  Check.eq_str "message" ~expected:"governed source verification is unavailable" (Error.to_string e);
  Check.check "one call" (!calls = 1);
  Check.check "store empty" (len () = 0)

let ordinary_drafts_and_provenance_cannot_claim_a_governed_scope () =
  let space, capability, scope = fixture () in
  let vault = in_memory_vault () in
  let original = draft "ordinary local fact" in
  let forged = Json.set "governed_source_scope" (Json.String (Scope.to_string scope)) (Record.draft_to_json original) in
  Check.check "forged draft refused" (Result.is_error (Record.draft_of_json forged));
  let id = ok "remember" (Vault.remember vault space capability original) in
  Check.check "no scope" (Record.governed_source_scope (get_record (Vault.store vault) id) = None)

let public_digest_helper_primes_an_exact_draft_allowlist () =
  let space, capability, scope = fixture () in
  let staged = draft "authenticated staged row" in
  let allowed = Governed.draft_digest staged in
  let vault, len = in_memory_vault_len () in
  let vault = Vault.with_governed_source_verifier (exact_draft_verifier allowed) vault in
  ignore (ok "staged" (Vault.remember_governed vault space capability staged scope "staging-proof" (ctx ())));
  unavailable "tampered" (Vault.remember_governed vault space capability (draft "tampered staged row") scope "staging-proof" (ctx ()));
  Check.check "one record" (len () = 1)

let tests =
  [ ("governed_ingestion_binds_exact_request_without_persisting_evidence", governed_ingestion_binds_exact_request_without_persisting_evidence);
    ("authorization_and_evidence_budget_precede_verifier_work", authorization_and_evidence_budget_precede_verifier_work);
    ("verifier_failure_is_fixed_and_leaves_no_write", verifier_failure_is_fixed_and_leaves_no_write);
    ("ordinary_drafts_and_provenance_cannot_claim_a_governed_scope", ordinary_drafts_and_provenance_cannot_claim_a_governed_scope);
    ("public_digest_helper_primes_an_exact_draft_allowlist", public_digest_helper_primes_an_exact_draft_allowlist) ]
