(* Port of typesec-memory/src/receipt/tests.rs, plus a byte-identity check
   against the token the Rust test produces for the same inputs. *)
module M = Typesec_memory
module R = Typesec_receipt

let failures = ref 0

let check name cond =
  if not cond then begin
    incr failures;
    Printf.printf "FAIL %s\n" name
  end

let issuer () = Option.get (R.Issuer.of_seed (String.make 32 '\009'))
let at = M.Time.ymd_hms 2026 7 4 12 0 0
let tomb = { M.Recall.forgotten = [ "mem-1"; "mem-2" ]; at }
let space = M.Space.create "user:alice" "profile"

(* The Rust test's token (ReceiptIssuer::new(SigningKey::from_bytes(&[9; 32])),
   same tombstone, subject and ttl), recorded from the Rust oracle. *)
let rust_token =
  "eyJzdWJqZWN0IjoiYWdlbnQ6a2VlcGVyIiwiYWN0aW9uIjoiZm9yZ2V0IiwicmVzb3VyY2UiOiJtZW1vcnkvdXNlcjphbGljZS9wcm9maWxlIiwidG9vbF9uYW1lIjoibWVtb3J5LmZvcmdldCIsImNhbGxfaWQiOiJtZW0tMSxtZW0tMiIsImlzc3VlZF9hdCI6IjIwMjYtMDctMDRUMTI6MDA6MDBaIiwiZXhwaXJlc19hdCI6IjIwMjYtMDctMDRUMTI6MDU6MDBaIn0"
  ^ ".CVozRFOlQhbHELHJaZlZnq5I7gJRjE72Iv7dtJhVt1juhWzUFk3HUkG_UR_YB9MdNXeh6kMX9jK5OUQa_cRyAg"

let () =
  let issuer = issuer () in
  let token = Typesec_memory_receipts.issue_receipt tomb issuer ~subject:"agent:keeper" space ~ttl_seconds:300 in
  let now = R.Time.add (Option.get (R.Time.of_unix ~sec:(Int64.to_int at.sec) ~nsec:at.nsec)) (R.Time.seconds 10) in
  (match R.Verifier.verify (R.Verifier.create (R.Issuer.verifying_key issuer)) token ~now with
  | Error e -> check ("fresh deletion receipt verifies: " ^ R.Receipt_error.to_string e) false
  | Ok v ->
      check "action" (v.action = "forget");
      check "resource" (v.resource = "memory/user:alice/profile");
      check "call id" (v.call_id = Some "mem-1,mem-2");
      check "tool" (v.tool_name = Some "memory.forget");
      check "subject" (v.subject = "agent:keeper"));
  check "expired after ttl"
    (Result.is_error
       (R.Verifier.verify
          (R.Verifier.create (R.Issuer.verifying_key issuer))
          token
          ~now:(R.Time.add (Option.get (R.Time.of_unix ~sec:(Int64.to_int at.sec) ~nsec:0)) (R.Time.seconds 300))));
  check "decoded claims match Rust's JSON"
    (R.Decision.to_json (Typesec_memory_receipts.decision (M.Receipt.decision_of_tombstone tomb ~subject:"agent:keeper" space ~ttl_seconds:300))
    = {|{"subject":"agent:keeper","action":"forget","resource":"memory/user:alice/profile","tool_name":"memory.forget","call_id":"mem-1,mem-2","issued_at":"2026-07-04T12:00:00Z","expires_at":"2026-07-04T12:05:00Z"}|});
  check "token byte-identical to Rust" (token = rust_token);
  Printf.printf "memory_receipt: %d failures\n" !failures;
  if !failures > 0 then exit 1
