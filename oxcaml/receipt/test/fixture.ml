(* Shared receipt fixtures (the helpers of receipt/tests.rs and
   receipt/cognition_tests.rs). *)

open Typesec_receipt
module Json = Typesec.Json
module B64 = Typesec_crypto.Base64
module Ed25519 = Typesec_crypto.Ed25519

let show = Receipt_error.to_string
let issuer_of byte = Option.get (Issuer.of_seed (String.make 32 (Char.chr byte)))
let verifier_of issuer = Verifier.create (Issuer.verifying_key issuer)
let digest c = "sha256:" ^ String.make 64 c

(* A token over arbitrary claim bytes, signed with seed [byte]
   (`ReceiptIssuer::issue_claims`, which Rust keeps private). *)
let raw_token byte claims =
  let key = Option.get (Ed25519.secret_key_of_seed (String.make 32 (Char.chr byte))) in
  B64.encode B64.url_safe_no_pad claims ^ "." ^ B64.encode B64.url_safe_no_pad (Ed25519.sign key claims)

let complete_claims () : Cognition.claims =
  {
    effect_ = Mutated;
    subject = "did:key:agent";
    resource = "memory/did:key:agent/research";
    job_id = "job-42";
    governed_source_scope = None;
    typedid_request_digest = digest '1';
    proposal_digest = digest '2';
    governed_scan_digest = digest '3';
    input_snapshot_digest = digest '4';
    policy_decision_digest = digest '5';
    authorization_receipt_digest = digest '6';
    prior_version = "version-41";
    resulting_version = "version-42";
    affected_ids = [ "mem-01"; "mem-02" ];
    backend_commit_id = "commit-42";
    authority_revalidated_at = Time.ymd_hms 2026 8 5 11 59 0;
    prepared_at = Time.ymd_hms 2026 8 5 12 0 0;
    committed_at = Time.ymd_hms 2026 8 5 12 0 2;
    issued_at = Time.ymd_hms 2026 8 5 12 0 3;
  }

let five_minutes = Time.minutes 5
let make claims = Cognition.make claims ~ttl:five_minutes
let receipt () = Check.ok ~show "receipt" (make (complete_claims ()))

let assert_fixed_error name result message =
  match result with
  | Ok _ -> Check.fail "%s: expected %S" name message
  | Error e -> Check.eq_str name ~expected:("invalid receipt claims: " ^ message) (show e)

(* serde_json::to_value / from_value round trips through a Json.t. *)
let to_value r = Result.get_ok (Json.parse (Cognition.to_json r))

let remove key = function
  | Json.Object fields -> Json.Object (List.filter (fun (k, _) -> k <> key) fields)
  | v -> v

let decode_value v = Typesec_serde.Serde_de.from_string (Json.to_string v) Cognition.decode
let decodes v = Result.is_ok (decode_value v)
