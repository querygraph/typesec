(* The Rust jwt/tests.rs, plus the authenticator inside the agent
   typestate and jsonwebtoken validation corner cases. *)

open Typesec
open Typesec_integrations
module A = Jwt.Authenticator
module Th = Th

let check_engine e ~subject ~action ~resource = Policy.check e ~subject ~action ~resource Policy.empty_context
let is_delegate = function Policy.Delegate _ -> true | _ -> false
let jwks_url = "https://issuer.example/.well-known/jwks.json"
let oct ?(kid = "test-key") k = Json.obj [ ("kty", Json.String "oct"); ("kid", Json.String kid); ("alg", Json.String "HS256"); ("k", Json.String k) ]
let jwks keys = Json.obj [ ("keys", Json.Array keys) ]

let hs256_config () =
  { (Jwt.Config.create ~issuer:"https://issuer.example" ~audience:"typesec-test" ~jwks_url) with algorithms = [ Jwt.Alg.HS256 ] }

let header ?kid () =
  match kid with
  | Some k -> Printf.sprintf {|{"typ":"JWT","alg":"HS256","kid":%S}|} k
  | None -> {|{"typ":"JWT","alg":"HS256"}|}

let claims ?(aud = "typesec-test") ?(extra = "") () =
  Printf.sprintf {|{"sub":"user_123","iss":"https://issuer.example","aud":%S,"exp":%d%s}|} aud (Th.now () + 600) extra

let hs256_token ?kid ?aud ?extra () = Th.hs_token ~secret:"secret" (header ?kid ()) (claims ?aud ?extra ())
let static_auth ?(keys = [ oct "c2VjcmV0" ]) () = A.create ~http:(Typesec_http.static_client [ (jwks_url, jwks keys) ]) (hs256_config ())

let claims_engine () =
  let e = Jwt.Claims_engine.from_permissions ~subject:"user_1" [ "read" ] in
  Th.check "direct permission" (check_engine e ~subject:"user_1" ~action:"read" ~resource:"project/123" = Policy.Allow);
  Th.check "missing permission delegates" (is_delegate (check_engine e ~subject:"user_1" ~action:"write" ~resource:"project/123"));
  let e = Jwt.Claims_engine.from_permissions ~subject:"user_1" [ "project:edit" ] in
  Th.check "resource-type permission" (check_engine e ~subject:"user_1" ~action:"edit" ~resource:"project/123" = Policy.Allow);
  Th.check "colon resource" (check_engine e ~subject:"user_1" ~action:"edit" ~resource:"project:9" = Policy.Allow);
  (match check_engine e ~subject:"user_2" ~action:"edit" ~resource:"project/123" with
   | Policy.Delegate d -> Th.eq "other subject" ~expected:"jwt claims are for 'user_1', not 'user_2'" d.reason
   | _ -> Th.fail "other subject" "not delegated");
  match check_engine e ~subject:"user_1" ~action:"read" ~resource:"x" with
  | Policy.Delegate d -> Th.eq "delegate text" ~expected:"jwt: permission 'read' not present in jwt claims" (Policy.delegation_to_string d)
  | _ -> Th.fail "delegate text" "not delegated"

let verifies_hs256_token () =
  let extra = {|,"org_id":"org_123","organization_membership_id":"om_123","role":"org_member","permissions":["org:view","project:read"]|} in
  match A.verify (static_auth ()) (hs256_token ~kid:"test-key" ~extra ()) with
  | Ok v ->
      Th.eq "subject" ~expected:"user_123" v.subject;
      Th.eq "membership subject" ~expected:"om_123" (Jwt.Claims.Verified.workos_membership_subject v);
      Th.check "permissions" (v.permissions = [ "org:view"; "project:read" ]);
      Th.check "roles" (v.roles = [ "org_member" ]);
      Th.check "engine from verified" (check_engine (Jwt.Claims_engine.create v) ~subject:"user_123" ~action:"view" ~resource:"org/1" = Policy.Allow)
  | Error e -> Th.fail "hs256 verifies" (A.error_to_string e)

let rejects_wrong_audience () =
  match A.verify (static_auth ()) (hs256_token ~kid:"test-key" ~aud:"other-audience" ()) with
  | Error e -> Th.eq "wrong audience" ~expected:"jwt validation failed: InvalidAudience" (A.error_to_string e)
  | Ok _ -> Th.fail "wrong audience" "accepted"

let unknown_kid_refetches_once () =
  let config = hs256_config () in
  (* No caching: an unknown kid causes the initial fetch plus one refetch. *)
  let http, requests = Typesec_http.recording_client [ (jwks_url, jwks [ oct "c2VjcmV0" ]) ] in
  let fresh = A.create ~http { config with jwks_ttl = 0.0 } in
  (match A.verify fresh (hs256_token ~kid:"rotated-away-key" ()) with
   | Error A.Missing_key -> ()
   | _ -> Th.fail "rotated kid" "expected Missing_key");
  Th.check "initial fetch + one refetch" (List.length (requests ()) = 2);
  (* Regression: a flood of forged kids against a recent cache fetches once. *)
  let http, requests = Typesec_http.recording_client [ (jwks_url, jwks [ oct "c2VjcmV0" ]) ] in
  let auth = A.create ~http config in
  for n = 0 to 49 do
    match A.verify auth (hs256_token ~kid:(Printf.sprintf "forged-%d" n) ()) with
    | Error A.Missing_key -> ()
    | _ -> Th.fail "forged kid" "expected Missing_key"
  done;
  Th.check "recent cache: no forced refetch" (List.length (requests ()) = 1);
  (* Once the cache is older than MIN_FORCED_REFRESH, an unknown kid refetches. *)
  let clock = ref 1000.0 in
  let http, requests = Typesec_http.recording_client [ (jwks_url, jwks [ oct "c2VjcmV0" ]) ] in
  let auth = A.create ~http ~clock:(fun () -> !clock) config in
  ignore (A.verify auth (hs256_token ~kid:"a" ()));
  clock := !clock +. 31.0;
  ignore (A.verify auth (hs256_token ~kid:"b" ()));
  Th.check "stale-enough cache refetches on unknown kid" (List.length (requests ()) = 2);
  clock := !clock +. 300.0;
  ignore (A.verify auth (hs256_token ~kid:"test-key" ()));
  Th.check "ttl expiry refetches" (List.length (requests ()) = 3)

let missing_kid_multiple_keys () =
  let auth = static_auth ~keys:[ oct ~kid:"a" "c2VjcmV0"; oct ~kid:"b" "b3RoZXI" ] () in
  (match A.verify auth (hs256_token ()) with
   | Error A.Missing_kid -> ()
   | _ -> Th.fail "missing kid, two keys" "expected Missing_kid");
  match A.verify (static_auth ()) (hs256_token ()) with
  | Ok v -> Th.eq "missing kid, one key" ~expected:"user_123" v.subject
  | Error e -> Th.fail "missing kid, one key" (A.error_to_string e)

let mismatched_claimed_subject () =
  let auth = A.authenticator (static_auth ()) in
  let token = hs256_token ~kid:"test-key" () in
  (match auth (Typestate.credentials ~subject:"user_999" ~token) with
   | Error e ->
       Th.eq "mismatch text"
         ~expected:"authentication failed: claimed subject 'user_999' does not match verified token subject 'user_123'"
         (Typestate.error_to_string e)
   | Ok _ -> Th.fail "mismatched subject" "accepted");
  (match auth (Typestate.credentials ~subject:"" ~token) with
   | Ok s -> Th.eq "unclaimed subject" ~expected:"user_123" s
   | Error e -> Th.fail "unclaimed subject" (Typestate.error_to_string e));
  (* Plugged into the agent typestate: the verified identity wins. *)
  let agent = Typestate.create (Jwt.Claims_engine.from_permissions ~subject:"user_123" [ "read" ]) in
  (match Typestate.authenticate_with agent (Typestate.credentials ~subject:"" ~token) auth with
   | Ok a -> Th.eq "typestate subject" ~expected:"user_123" (Typestate.subject a)
   | Error e -> Th.fail "typestate" (Typestate.error_to_string e));
  match auth (Typestate.credentials ~subject:"user_123" ~token:"not.a.jwt") with
  | Error e ->
      Th.eq "bad token text"
        ~expected:"authentication failed: jwt verification failed: jwt validation failed: Base64 error: Invalid last symbol 116, offset 2."
        (Typestate.error_to_string e)
  | Ok _ -> Th.fail "bad token" "accepted"

(* jsonwebtoken behaviours the Rust configuration exposes (each text was
   checked against the Rust oracle). *)
let validation_corners () =
  let verify tok = match A.verify (static_auth ()) tok with Ok (v : Jwt.Claims.Verified.t) -> "ok " ^ v.subject | Error e -> A.error_to_string e in
  let tok c = Th.hs_token ~secret:"secret" (header ~kid:"test-key" ()) c in
  let now = Th.now () in
  let c ?(iss = "https://issuer.example") exp more = Printf.sprintf {|{"sub":"u","iss":%S,"aud":"typesec-test","exp":%d%s}|} iss exp more in
  let expect name expected t = Th.eq name ~expected (verify t) in
  expect "expired beyond leeway" "jwt validation failed: ExpiredSignature" (tok (c (now - 120) ""));
  expect "expired within leeway" "ok u" (tok (c (now - 30) ""));
  expect "nbf is not validated" "ok u" (tok (c (now + 600) (Printf.sprintf {|,"nbf":%d|} (now + 6000))));
  expect "wrong issuer" "jwt validation failed: InvalidIssuer" (tok (c ~iss:"https://evil" (now + 600) ""));
  expect "missing exp" "jwt validation failed: JSON error: missing field `exp` at line 1 column 63"
    (tok {|{"sub":"u","iss":"https://issuer.example","aud":"typesec-test"}|});
  expect "float exp" "jwt validation failed: JSON error: invalid type: floating point `1.5`, expected usize at line 1 column 40"
    (tok {|{"sub":"u","iss":"i","aud":"a","exp":1.5}|});
  expect "aud list" "ok u" (tok (Printf.sprintf {|{"sub":"u","iss":"https://issuer.example","aud":["x","typesec-test"],"exp":%d}|} (now + 60)));
  expect "bad aud shape" "jwt validation failed: JSON error: data did not match any variant of untagged enum Audience at line 1 column 51"
    (tok {|{"sub":"u","iss":"https://issuer.example","aud":[1],"exp":1}|});
  expect "malformed nbf desyncs the lenient view" "jwt validation failed: JSON error: expected `,` or `}` at line 1 column 88"
    (tok {|{"sub":"u","iss":"https://issuer.example","aud":"typesec-test","exp":4102444800,"nbf":[1]}|});
  expect "unicode in a type error"
    {|jwt validation failed: JSON error: invalid type: string "é\u{301}\u{200b}\t", expected usize at line 1 column 87|}
    (tok {|{"sub":"u","iss":"https://issuer.example","aud":"typesec-test","exp":"é\u0301\u200b\t"}|});
  expect "alg outside config" "jwt validation failed: InvalidAlgorithm"
    (Th.hs_token ~alg:"HS384" ~secret:"secret" {|{"alg":"HS384","kid":"test-key"}|} (c (now + 60) ""));
  expect "unknown alg"
    "jwt validation failed: JSON error: unknown variant `none`, expected one of `HS256`, `HS384`, `HS512`, `ES256`, `ES384`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `EdDSA` at line 1 column 13"
    (Th.hs_token ~secret:"secret" {|{"alg":"none","kid":"test-key"}|} (c (now + 60) ""));
  let good = tok (c (now + 60) "") in
  expect "tampered" "jwt validation failed: InvalidSignature" (String.sub good 0 (String.length good - 2) ^ "AA");
  expect "two segments" "jwt validation failed: InvalidToken" "abc.def"

let run () =
  claims_engine ();
  verifies_hs256_token ();
  rejects_wrong_audience ();
  unknown_kid_refetches_once ();
  missing_kid_multiple_keys ();
  mismatched_claimed_subject ();
  validation_corners ()
