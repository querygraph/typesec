(* did/crypto.rs and did/replay.rs unit tests *)

open Typesec_did

let hex_round_trip () =
  let bytes = "\x00\x01\x09\x0a\x10\xab\xcd\xef\xff" in
  Check.eq_str "encode" ~expected:"0001090a10abcdefff" (Crypto.hex_encode bytes);
  Check.check "decode" (Crypto.hex_decode "0001090a10abcdefff" = Ok bytes);
  Check.check "mixed case" (Crypto.hex_decode "0001090A10AbCdEfFf" = Ok bytes)

let hex_rejects () =
  List.iter
    (fun s -> Check.check s (Crypto.hex_decode s = Error Did_error.Invalid_hex))
    [ "0"; "0g"; "\xf0\x9f\x92\xa9" ]

let canonical_hex () =
  Check.check "lower" (Crypto.is_canonical_hex "0001090a10abcdefff");
  Check.check "empty" (Crypto.is_canonical_hex "");
  Check.check "upper" (not (Crypto.is_canonical_hex "0001090A"));
  Check.check "odd" (not (Crypto.is_canonical_hex "abc"));
  Check.check "non-hex" (not (Crypto.is_canonical_hex "0g"))

let claim (s : Replay.t) key e n = Result.get_ok (s.claim ~key ~expires_at:e ~now:n)

let replay_through_expiry () =
  let s = Replay.in_memory () in
  Check.check "first" (claim s "envelope" 20L 10L);
  Check.check "active" (not (claim s "envelope" 20L 19L));
  Check.check "expiry second" (not (claim s "envelope" 20L 20L))

let replay_reclaim () =
  let s = Replay.in_memory () in
  Check.check "first" (claim s "envelope" 20L 10L);
  Check.check "reclaim" (claim s "envelope" 40L 21L);
  Check.check "again" (not (claim s "envelope" 40L 21L))

let replay_pruning () =
  let s = Replay.in_memory () in
  Check.check "early" (claim s "early" 20L 10L);
  Check.check "late" (claim s "late" 40L 10L);
  Check.check "new" (claim s "new" 50L 21L);
  Check.check "late active" (not (claim s "late" 40L 21L));
  Check.check "early pruned" (claim s "early" 50L 21L)

let dids () =
  Check.check "web" (Result.is_ok (Did.parse "did:web:example.com"));
  Check.check "bad" (Result.is_error (Did.parse "not-a-did"));
  Check.eq_str "web" ~expected:"did:web:typesec.dev" (Did.as_str (Common.web "typesec.dev"));
  Check.check "empty method" (Result.is_error (Did.parse "did::x"));
  Check.check "web slash" (Did.web "a/b" = Error (Did_error.Invalid_did "did:web:a/b"))

let tests =
  [
    ("hexadecimal_round_trip_uses_canonical_lowercase", hex_round_trip);
    ("hexadecimal_decode_rejects_odd_and_invalid_inputs", hex_rejects);
    ("canonical_hex_is_lowercase_only", canonical_hex);
    ("active_claims_are_rejected_through_the_expiry_second", replay_through_expiry);
    ("expired_claims_can_be_reclaimed", replay_reclaim);
    ("expiration_pruning_preserves_later_active_claims", replay_pruning);
    ("dids_parse_and_reject_bad_values", dids);
  ]
