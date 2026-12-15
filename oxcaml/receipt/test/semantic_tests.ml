(* receipt/tests.rs (semantic receipts) *)

open Typesec_receipt
open Fixture

let build ?(version = 1L) ?(binding = None) ?(subject = "agent") ~artifact ~action ~ttl now =
  Semantic.make ~subject ~action ~resource:"semantic://m/f" ~model_id:"m" ~model_version:version
    ~artifact_hash:artifact ~policy_hash:(digest '2') ~physical_binding_hash:binding ~now ~ttl

let every_action_round_trips () =
  let now = Time.now () in
  let issuer = issuer_of 9 in
  let verifier = verifier_of issuer in
  List.iter
    (fun action ->
      let receipt =
        Check.ok ~show "make"
          (Semantic.make ~subject:"did:key:publisher" ~action ~resource:"semantic://tpcds/store_sales"
             ~model_id:"tpcds" ~model_version:1L ~artifact_hash:(digest '1') ~policy_hash:(digest '2')
             ~physical_binding_hash:(Some (digest '3')) ~now ~ttl:(Time.minutes 5))
      in
      let token = Issuer.issue_semantic issuer receipt in
      let v = Check.ok ~show "verify" (Verifier.verify_semantic verifier token ~now) in
      Check.check (Semantic.action_name action) (v = receipt))
    Semantic.all_actions

let rejects_unbound_or_tampered () =
  let now = Time.now () in
  (match build ~version:0L ~artifact:(digest '1') ~action:Consume_model ~ttl:(Time.minutes 1) now with
  | Error (Invalid_claims "model version must be positive") -> ()
  | _ -> Check.fail "version 0 must be rejected");
  let issuer = issuer_of 8 in
  let receipt = Check.ok ~show "make" (build ~artifact:(digest '1') ~action:Access_field ~ttl:(Time.minutes 1) now) in
  let token = Bytes.of_string (Issuer.issue_semantic issuer receipt) in
  Bytes.set token 5 (if Bytes.get token 5 = 'A' then 'B' else 'A');
  Check.check "tampered"
    (Verifier.verify_semantic (verifier_of issuer) (Bytes.to_string token) ~now = Error Bad_signature)

let requires_lowercase_digests () =
  let now = Time.now () in
  let b artifact = build ~artifact ~action:Access_field ~ttl:(Time.minutes 1) now in
  Check.check "lowercase ok" (Result.is_ok (b ("sha256:" ^ String.concat "" (List.init 32 (fun _ -> "ab")))));
  match b ("sha256:" ^ String.concat "" (List.init 32 (fun _ -> "AB"))) with
  | Error (Invalid_claims "artifact hash must be sha256 with lowercase hex") -> ()
  | _ -> Check.fail "uppercase must be rejected"

let validation_messages () =
  let now = Time.now () in
  let msg r = match r with Error e -> show e | Ok _ -> "ok" in
  Check.eq_str "blank subject" ~expected:"invalid receipt claims: subject must not be empty"
    (msg (build ~subject:" \t" ~artifact:(digest '1') ~action:Access_field ~ttl:(Time.minutes 1) now));
  Check.eq_str "binding" ~expected:"invalid receipt claims: physical binding hash must be sha256 with lowercase hex"
    (msg (build ~binding:(Some "sha256:x") ~artifact:(digest '1') ~action:Access_field ~ttl:(Time.minutes 1) now));
  Check.eq_str "expiry" ~expected:"invalid receipt claims: semantic receipt expiry must follow issuance"
    (msg (build ~artifact:(digest '1') ~action:Access_field ~ttl:Time.zero now))

let tests =
  [
    ("every_semantic_action_round_trips_as_signed_model_bound_claims", every_action_round_trips);
    ("semantic_receipt_rejects_unbound_or_tampered_claims", rejects_unbound_or_tampered);
    ("semantic_receipt_requires_lowercase_digests", requires_lowercase_digests);
    ("semantic_validation_messages", validation_messages);
  ]
