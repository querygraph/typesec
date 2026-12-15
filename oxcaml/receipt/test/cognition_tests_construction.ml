(* receipt/cognition_tests/{bounds,construction,issuance,no_change}.rs *)

open Typesec_receipt
open Fixture

let window = "invalid cognition receipt validity window"
let affected = "invalid cognition receipt affected IDs"

type setter = Cognition.claims -> string -> Cognition.claims

let identity_setters : setter list =
  [
    (fun c v -> { c with subject = v });
    (fun c v -> { c with resource = v });
    (fun c v -> { c with job_id = v });
    (fun c v -> { c with backend_commit_id = v });
    (fun c v -> { c with prior_version = v });
    (fun c v -> { c with resulting_version = v });
  ]

let identity_limit_is_inclusive () =
  List.iter
    (fun set ->
      let c = set (complete_claims ()) (String.make Cognition.max_identity_bytes 'x') in
      ignore (Check.ok ~show "max identity" (make c)))
    identity_setters

let ids n = List.init n (Printf.sprintf "id-%04d")

let affected_id_count_limit_is_inclusive () =
  ignore (Check.ok ~show "exact" (make { (complete_claims ()) with affected_ids = ids Cognition.max_affected_id_count }));
  assert_fixed_error "over" (make { (complete_claims ()) with affected_ids = ids (Cognition.max_affected_id_count + 1) }) affected

let large_sorted_ids count =
  List.init count (fun i ->
      let prefix = Printf.sprintf "%04d:" i in
      prefix ^ String.make (Cognition.max_identity_bytes - String.length prefix) 'x')

let aggregate_affected_id_bytes () =
  let exact = Cognition.max_affected_id_bytes / Cognition.max_identity_bytes in
  ignore (Check.ok ~show "exact" (make { (complete_claims ()) with affected_ids = large_sorted_ids exact }));
  assert_fixed_error "over" (make { (complete_claims ()) with affected_ids = large_sorted_ids (exact + 1) }) affected

let rejects_incomplete () =
  assert_fixed_error "incomplete"
    (make { (complete_claims ()) with proposal_digest = "" })
    "invalid cognition receipt digest"

let rejects_invalid_windows () =
  List.iter
    (fun ttl -> assert_fixed_error "ttl" (Cognition.make (complete_claims ()) ~ttl) window)
    [ Time.zero; Time.seconds (-1) ];
  let m = Time.max_utc in
  assert_fixed_error "overflow"
    (Cognition.make { (complete_claims ()) with prepared_at = m; committed_at = m; issued_at = m } ~ttl:(Time.seconds 1))
    window

let rejects_inverted_phase_times () =
  let c = complete_claims () in
  let ns = Time.nanoseconds 1 in
  assert_fixed_error "authority" (make { c with authority_revalidated_at = Time.add c.prepared_at ns }) window;
  assert_fixed_error "commit" (make { c with committed_at = Time.sub c.prepared_at ns }) window;
  assert_fixed_error "issue" (make { c with issued_at = Time.sub c.committed_at ns }) window

let issued_at_may_equal_committed_at () =
  let c = complete_claims () in
  let r = Check.ok ~show "make" (make { c with issued_at = c.committed_at }) in
  Check.check "equal" (Time.equal (Cognition.issued_at r) (Cognition.committed_at r))

let issued_at_may_not_equal_expiry () =
  let c = complete_claims () in
  assert_fixed_error "expiry" (make { c with issued_at = Time.add c.prepared_at five_minutes }) window

let schema_required_and_exact () =
  Check.check "missing" (not (decodes (remove "schemaVersion" (to_value (receipt ())))));
  Check.check "unsupported"
    (not (decodes (Typesec.Json.set "schemaVersion" (Typesec.Json.int (Cognition.schema_version + 1)) (to_value (receipt ())))))

let issuer_rejects_outside_window () =
  let issuer = issuer_of 11 and r = receipt () in
  (match Issuer.issue_cognition issuer r ~now:(Time.sub (Cognition.issued_at r) (Time.nanoseconds 1)) with
  | Error (Not_yet_valid _) -> ()
  | _ -> Check.fail "expected NotYetValid");
  match Issuer.issue_cognition issuer r ~now:(Cognition.expires_at r) with
  | Error (Expired _) -> ()
  | _ -> Check.fail "expected Expired"

let future_times_fail_closed () =
  let issuer = issuer_of 11 and r = receipt () in
  (match Issuer.issue_cognition issuer r ~now:(Time.sub (Cognition.committed_at r) (Time.nanoseconds 1)) with
  | Error (Not_yet_valid _) -> ()
  | _ -> Check.fail "expected NotYetValid");
  ignore (Check.ok ~show "issue" (Issuer.issue_cognition issuer r ~now:(Cognition.issued_at r)))

let no_change_round_trips () =
  let c = complete_claims () in
  let r =
    Check.ok ~show "make" (make { c with effect_ = No_change; resulting_version = c.prior_version; affected_ids = [] })
  in
  let issuer = issuer_of 13 in
  let token = Check.ok ~show "issue" (Issuer.issue_cognition issuer r ~now:(Cognition.issued_at r)) in
  let v = Check.ok ~show "verify" (Verifier.verify_cognition (verifier_of issuer) token ~now:(Cognition.issued_at r)) in
  Check.check "effect" (Cognition.effect_ v = No_change);
  Check.check "ids" (Cognition.affected_ids v = []);
  Check.check "versions" (Cognition.prior_version v = Cognition.resulting_version v)

let effect_must_match () =
  let c = complete_claims () in
  assert_fixed_error "no_change versions" (make { c with effect_ = No_change }) "invalid cognition receipt versions";
  assert_fixed_error "no_change ids" (make { c with effect_ = No_change; resulting_version = c.prior_version }) affected;
  assert_fixed_error "mutated ids" (make { c with affected_ids = [] }) affected

let wire_requires_effect () = Check.check "effect" (not (decodes (remove "effect" (to_value (receipt ())))))

let tests =
  [
    ("identity_limit_is_inclusive", identity_limit_is_inclusive);
    ("affected_id_count_limit_is_inclusive", affected_id_count_limit_is_inclusive);
    ("receipt_bounds_aggregate_affected_id_bytes", aggregate_affected_id_bytes);
    ("constructor_rejects_incomplete_claims_immediately", rejects_incomplete);
    ("constructor_rejects_invalid_expiry_windows_without_panicking", rejects_invalid_windows);
    ("constructor_rejects_inverted_phase_times", rejects_inverted_phase_times);
    ("issued_at_may_equal_committed_at", issued_at_may_equal_committed_at);
    ("issued_at_may_not_equal_expiry", issued_at_may_not_equal_expiry);
    ("receipt_schema_is_required_and_exact", schema_required_and_exact);
    ("issuer_rejects_receipts_outside_their_issuance_window", issuer_rejects_outside_window);
    ("future_backend_and_first_issuance_times_fail_closed", future_times_fail_closed);
    ("no_change_receipt_round_trips_explicit_effect", no_change_round_trips);
    ("effect_must_match_versions_and_affected_ids", effect_must_match);
    ("current_receipt_wire_requires_effect", wire_requires_effect);
  ]
