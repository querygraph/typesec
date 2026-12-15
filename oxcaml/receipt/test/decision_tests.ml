(* receipt/tests.rs *)

open Typesec_receipt
open Fixture

let now () = Time.ymd_hms 2026 7 3 12 0 0
let issuer () = issuer_of 7

let receipt () =
  Decision.make ~subject:"agent:analyst" ~action:"read" ~resource:"reports/q1" ~now:(now ()) ~ttl:(Time.seconds 300)
  |> Decision.for_tool_call "read_report" (Some "call_1")

let round_trip () =
  let issuer = issuer () in
  let token = Issuer.issue issuer (receipt ()) in
  let v = Check.ok ~show "verify" (Verifier.verify (verifier_of issuer) token ~now:(Time.add (now ()) (Time.seconds 10))) in
  Check.check "claims preserved" (v = receipt ());
  Check.check "tool" (v.tool_name = Some "read_report");
  Check.check "call" (v.call_id = Some "call_1")

let expired_and_future () =
  let issuer = issuer () in
  let token = Issuer.issue issuer (receipt ()) in
  let verifier = verifier_of issuer in
  (match Verifier.verify verifier token ~now:(Time.add (now ()) (Time.seconds 300)) with
  | Error (Expired _ as e) ->
      Check.eq_str "expired text"
        ~expected:"receipt expired at 2026-07-03 12:05:00 UTC (now 2026-07-03 12:05:00 UTC)" (show e)
  | _ -> Check.fail "expected Expired");
  match Verifier.verify verifier token ~now:(Time.sub (now ()) (Time.seconds 1)) with
  | Error (Not_yet_valid _ as e) ->
      Check.eq_str "future text"
        ~expected:"receipt issued in the future (2026-07-03 12:00:00 UTC, now 2026-07-03 11:59:59 UTC)" (show e)
  | _ -> Check.fail "expected NotYetValid"

let wrong_key_and_tampered () =
  let issuer = issuer () in
  let token = Issuer.issue issuer (receipt ()) in
  let other = Verifier.create (Issuer.verifying_key (issuer_of 9)) in
  Check.check "wrong key" (Verifier.verify other token ~now:(now ()) = Error Bad_signature);
  let inflated =
    Decision.make ~subject:"agent:analyst" ~action:"delete" ~resource:"reports/*" ~now:(now ()) ~ttl:(Time.seconds 300)
  in
  let claims = B64.encode B64.url_safe_no_pad (Decision.to_json inflated) in
  let signature = List.nth (String.split_on_char '.' token) 1 in
  Check.check "forged"
    (Verifier.verify (verifier_of issuer) (claims ^ "." ^ signature) ~now:(now ()) = Error Bad_signature)

let malformed () =
  let verifier = verifier_of (issuer ()) in
  List.iter
    (fun token ->
      match Verifier.verify verifier token ~now:(now ()) with
      | Error (Malformed _ | Bad_signature) -> ()
      | _ -> Check.fail "token %S must be malformed" token)
    [ ""; "no-separator"; "a.b"; "!!!.???" ]

let tests =
  [
    ("round_trip_verifies_and_preserves_claims", round_trip);
    ("expired_and_future_receipts_are_rejected", expired_and_future);
    ("wrong_key_and_tampered_claims_are_rejected", wrong_key_and_tampered);
    ("malformed_tokens_error_cleanly", malformed);
  ]
