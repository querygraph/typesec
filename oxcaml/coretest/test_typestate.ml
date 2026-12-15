(* crates/typesec-core/src/typestate/tests.rs. *)

open Typesec
open Test_harness
module T = Typestate

let fixed_subject verified : T.authenticator =
 fun creds -> if T.Token.expose creds.token = "valid-token" then Ok verified else Error (T.Auth_failed "bad token")

let is_auth_failed = function Error (T.Auth_failed _) -> true | _ -> false

let run () =
  test "authenticate_unverified_transitions_state" (fun () ->
      let auth = get_ok "auth" (T.authenticate_unverified (T.create allow_all) (T.credentials ~subject:"agent:test" ~token:"secret-token")) in
      eq_str "subject" (T.subject auth) "agent:test");
  test "credentials_debug_redacts_token" (fun () ->
      let rendered = T.credentials_to_string (T.credentials ~subject:"agent:test" ~token:"super-secret-bearer") in
      check "no secret" (not (contains ~sub:"super-secret-bearer" rendered));
      check "redacted" (contains ~sub:"<redacted>" rendered));
  test "credentials_can_be_zeroized" (fun () ->
      let creds = T.credentials ~subject:"agent:test" ~token:"super-secret-bearer" in
      T.zeroize_credentials creds;
      check "subject empty" (creds.subject = "");
      check "token empty" (T.Token.is_empty creds.token));
  test "empty_subject_fails_auth" (fun () ->
      let r = T.authenticate_unverified (T.create allow_all) (T.credentials ~subject:"" ~token:"token") in
      check "AuthFailed" (is_auth_failed r);
      match r with Error e -> eq_str "message" (T.error_to_string e) "authentication failed: subject cannot be empty" | Ok _ -> ());
  test "empty_token_fails_auth" (fun () ->
      let r = T.authenticate_unverified (T.create allow_all) (T.credentials ~subject:"agent:test" ~token:"") in
      check "AuthFailed" (is_auth_failed r);
      match r with Error e -> eq_str "message" (T.error_to_string e) "authentication failed: token cannot be empty" | Ok _ -> ());
  test "authenticate_with_uses_verified_subject_not_claimed" (fun () ->
      let creds = T.credentials ~subject:"agent:claimed-admin" ~token:"valid-token" in
      let auth = get_ok "auth" (T.authenticate_with (T.create allow_all) creds (fixed_subject "agent:verified")) in
      eq_str "verified" (T.subject auth) "agent:verified");
  test "authenticate_with_rejects_bad_token" (fun () ->
      let creds = T.credentials ~subject:"agent:any" ~token:"wrong-token" in
      check "AuthFailed" (is_auth_failed (T.authenticate_with (T.create allow_all) creds (fixed_subject "agent:verified"))));
  test "authenticate_with_rejects_empty_verified_subject" (fun () ->
      let creds = T.credentials ~subject:"agent:any" ~token:"valid-token" in
      match T.authenticate_with (T.create allow_all) creds (fixed_subject "") with
      | Error e -> eq_str "message" (T.error_to_string e) "authentication failed: authenticator returned an empty subject"
      | Ok _ -> fail "empty subject accepted");
  test "token_display_is_redacted" (fun () -> eq_str "token" (T.Token.to_string (T.Token.create "s3cret")) "Token(<redacted>)")
