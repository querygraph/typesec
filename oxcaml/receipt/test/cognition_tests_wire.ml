(* receipt/cognition_tests/{golden,round_trip,validation,wire}.rs *)

open Typesec_receipt
open Fixture
module Json = Typesec.Json

let read_fixture name = String.trim (In_channel.with_open_bin (Filename.concat "fixtures" name) In_channel.input_all)
let fixture_json () = read_fixture "receipt-v3.json"
let fixture_token () = read_fixture "receipt-v3.token"
let decode_str s = Typesec_serde.Serde_de.from_string s Cognition.decode

let golden_wire_and_token () =
  let r = receipt () in
  Check.eq_str "json" ~expected:(fixture_json ()) (Cognition.to_json r);
  Check.eq_str "token" ~expected:(fixture_token ())
    (Check.ok ~show "issue" (Issuer.issue_cognition (issuer_of 11) r ~now:(Cognition.issued_at r)))

let golden_resigns () =
  let r = Check.ok "decode" (decode_str (fixture_json ())) in
  let issuer = issuer_of 11 in
  Check.eq_str "resigned" ~expected:(fixture_token ())
    (Check.ok ~show "issue" (Issuer.issue_cognition issuer r ~now:(Time.add (Cognition.issued_at r) (Time.seconds 1))));
  let v = Check.ok ~show "verify" (Verifier.verify_cognition (verifier_of issuer) (fixture_token ()) ~now:(Cognition.issued_at r)) in
  Check.check "equal" (Cognition.equal v r)

let round_trips_all_evidence () =
  let issuer = issuer_of 11 and r = receipt () in
  let token = Check.ok ~show "issue" (Issuer.issue_cognition issuer r ~now:(Cognition.issued_at r)) in
  let recovered = Check.ok "decode" (decode_str (Cognition.to_json r)) in
  Check.eq_str "resign" ~expected:token
    (Check.ok ~show "issue" (Issuer.issue_cognition issuer recovered ~now:(Time.add (Cognition.issued_at recovered) (Time.seconds 1))));
  let v =
    Check.ok ~show "verify"
      (Verifier.verify_cognition (verifier_of issuer) token ~now:(Time.add (Cognition.issued_at r) (Time.seconds 1)))
  in
  Check.check "verified" (Cognition.equal v r);
  Check.check "recovered" (Cognition.equal recovered r)

let composite_scope () =
  let issuer = issuer_of 12 in
  let r = Check.ok ~show "make" (make { (complete_claims ()) with governed_source_scope = Some (digest 'a') }) in
  let token = Check.ok ~show "issue" (Issuer.issue_cognition issuer r ~now:(Cognition.issued_at r)) in
  let v = Check.ok ~show "verify" (Verifier.verify_cognition (verifier_of issuer) token ~now:(Cognition.issued_at r)) in
  Check.check "scope" (Cognition.governed_source_scope v = Cognition.governed_source_scope r)

let optional_scope () =
  let d = Check.ok "decode" (decode_value (remove "governedSourceScope" (to_value (receipt ())))) in
  Check.check "none" (Cognition.governed_source_scope d = None);
  ignore (Check.ok ~show "validate" (Cognition.validate d))

let wire_distinguishes_times () =
  let r = receipt () in
  let v = to_value r in
  Check.check "schema" (Json.get "schemaVersion" v = Some (Json.int 3));
  Check.check "revalidated" (Json.get_string "authorityRevalidatedAt" v = Some "2026-08-05T11:59:00Z");
  Check.check "prepared" (Json.get_string "preparedAt" v = Some "2026-08-05T12:00:00Z");
  Check.check "committed" (Json.get_string "committedAt" v = Some "2026-08-05T12:00:02Z");
  Check.check "issued" (Json.get_string "issuedAt" v = Some "2026-08-05T12:00:03Z");
  Check.check "expiry anchored" (Time.equal (Cognition.expires_at r) (Time.add (Cognition.prepared_at r) five_minutes));
  Check.check "not commit anchored"
    (not (Time.equal (Cognition.expires_at r) (Time.add (Cognition.committed_at r) five_minutes)));
  Check.check "scan <> snapshot" (Cognition.governed_scan_digest r <> Cognition.input_snapshot_digest r)

let verification_window () =
  let issuer = issuer_of 11 and r = receipt () in
  let token = Check.ok ~show "issue" (Issuer.issue_cognition issuer r ~now:(Cognition.issued_at r)) in
  let verifier = verifier_of issuer in
  Check.check "at issue" (Result.is_ok (Verifier.verify_cognition verifier token ~now:(Cognition.issued_at r)));
  (match Verifier.verify_cognition verifier token ~now:(Time.sub (Cognition.issued_at r) (Time.nanoseconds 1)) with
  | Error (Not_yet_valid _) -> ()
  | _ -> Check.fail "expected NotYetValid");
  match Verifier.verify_cognition verifier token ~now:(Cognition.expires_at r) with
  | Error (Expired _) -> ()
  | _ -> Check.fail "expected Expired"

let signatures_bind_exact_bytes () =
  let issuer = issuer_of 11 and r = receipt () in
  let token = Check.ok ~show "issue" (Issuer.issue_cognition issuer r ~now:(Cognition.issued_at r)) in
  let forged = Json.set "proposalDigest" (Json.String (digest 'a')) (to_value r) in
  let claims = B64.encode B64.url_safe_no_pad (Json.to_string forged) in
  let signature = List.nth (String.split_on_char '.' token) 1 in
  Check.check "forged"
    (Verifier.verify_cognition (verifier_of issuer) (claims ^ "." ^ signature) ~now:(Cognition.issued_at r)
    = Error Bad_signature)

let canonical_identities () =
  List.iter
    (fun set ->
      List.iter
        (fun bad ->
          assert_fixed_error "identity" (make (set (complete_claims ()) bad)) "invalid cognition receipt identity")
        [ ""; " leading"; "trailing "; "control\ncharacter"; String.make (Cognition.max_identity_bytes + 1) 'x' ])
    Cognition_tests_construction.identity_setters

let digest_setters : Cognition_tests_construction.setter list =
  [
    (fun c v -> { c with typedid_request_digest = v });
    (fun c v -> { c with proposal_digest = v });
    (fun c v -> { c with governed_scan_digest = v });
    (fun c v -> { c with input_snapshot_digest = v });
    (fun c v -> { c with policy_decision_digest = v });
    (fun c v -> { c with authorization_receipt_digest = v });
  ]

let canonical_digests () =
  List.iter
    (fun set ->
      List.iter
        (fun bad -> assert_fixed_error "digest" (make (set (complete_claims ()) bad)) "invalid cognition receipt digest")
        [
          "sha256:abc"; "sha512:" ^ String.make 64 'a'; "sha256:" ^ String.make 65 'a'; "sha256:" ^ String.make 64 'A';
          "sha256:" ^ String.make 64 'a' ^ " ";
        ])
    digest_setters

let grant_not_snapshot () =
  let c = complete_claims () in
  assert_fixed_error "substitute" (make { c with input_snapshot_digest = c.governed_scan_digest })
    "invalid cognition receipt digest"

let optional_scope_versions_ids () =
  let c = complete_claims () in
  assert_fixed_error "scope" (make { c with governed_source_scope = Some "scope:local" }) "invalid cognition receipt digest";
  assert_fixed_error "versions" (make { c with resulting_version = c.prior_version }) "invalid cognition receipt versions";
  List.iter
    (fun ids -> assert_fixed_error "ids" (make { c with affected_ids = ids }) "invalid cognition receipt affected IDs")
    [ []; [ "mem-02"; "mem-01" ]; [ "mem-01"; "mem-01" ]; [ "invalid\nid" ] ]

let rejects_unversioned_and_legacy () =
  let current = to_value (receipt ()) in
  Check.check "unversioned" (not (decodes (remove "schemaVersion" current)));
  List.iter (fun v -> Check.check "legacy" (not (decodes (Json.set "schemaVersion" (Json.int v) current)))) [ 1; 2 ];
  Check.check "v2 shape" (not (decodes (remove "issuedAt" (Json.set "schemaVersion" (Json.int 2) current))))

let rejects_unknown_fields () =
  Check.check "unknown"
    (not (decodes (Json.set "unexpectedEvidence" (Json.String "must-not-be-ignored") (to_value (receipt ())))))

let rejects_invalid_shapes () =
  let current = to_value (receipt ()) in
  List.iter
    (fun (field, value) -> Check.check field (not (decodes (Json.set field value current))))
    [
      ("proposalDigest", Json.String "sha256:invalid");
      ("resultingVersion", Json.String "version-41");
      ("affectedIds", Json.Array []);
      ("issuedAt", Json.String "2026-08-05T11:59:59Z");
      ("expiresAt", Json.String "2026-08-05T12:00:03Z");
    ]

let rejects_signed_invalid () =
  let r = receipt () in
  let invalid = Json.set "issuedAt" (Json.String "2026-08-05T11:59:59Z") (to_value r) in
  let token = raw_token 11 (Json.to_string invalid) in
  match Verifier.verify_cognition (verifier_of (issuer_of 11)) token ~now:(Cognition.issued_at r) with
  | Error (Malformed m as e) ->
      Check.eq_str "message" ~expected:"claims are not valid JSON: invalid receipt claims: invalid cognition receipt validity window" m;
      ignore e
  | _ -> Check.fail "expected Malformed"

let tests =
  [
    ("receipt_v3_wire_and_token_match_the_exact_golden_fixture", golden_wire_and_token);
    ("decoded_golden_receipt_resigns_to_byte_identical_token", golden_resigns);
    ("cognition_receipt_round_trips_all_commit_evidence", round_trips_all_evidence);
    ("cognition_receipt_round_trips_composite_governed_source_scope", composite_scope);
    ("local_v3_receipt_may_omit_the_optional_governed_scope", optional_scope);
    ("wire_distinguishes_revalidation_preparation_commit_and_expiry", wire_distinguishes_times);
    ("verification_enforces_the_issuance_to_preparation_anchored_expiry_window", verification_window);
    ("signatures_bind_exact_opaque_claim_bytes", signatures_bind_exact_bytes);
    ("receipt_requires_bounded_canonical_identities", canonical_identities);
    ("receipt_requires_canonical_lowercase_sha256_evidence", canonical_digests);
    ("governed_grant_cannot_be_substituted_for_the_input_snapshot", grant_not_snapshot);
    ("receipt_validates_optional_scope_versions_and_affected_ids", optional_scope_versions_ids);
    ("wire_rejects_unversioned_and_legacy_receipts", rejects_unversioned_and_legacy);
    ("wire_rejects_unknown_fields", rejects_unknown_fields);
    ("wire_rejects_invalid_claim_shapes_during_deserialization", rejects_invalid_shapes);
    ("verifier_rejects_signed_but_semantically_invalid_wire_claims", rejects_signed_invalid);
  ]
