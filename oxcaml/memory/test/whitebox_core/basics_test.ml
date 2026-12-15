(* label.rs, space.rs, record.rs and governed.rs tests, plus the SHA-256
   and timestamp primitives the port had to supply itself. *)

open Typesec
open Check

let at y m d = Time.ymd_hms y m d 0 0 0

let label_order_is_least_to_most_restrictive () =
  check "public < internal" (Label.compare Label.Public Label.Internal < 0);
  check "internal < sensitive" (Label.compare Label.Internal Label.Sensitive < 0);
  check "sensitive < secret" (Label.compare Label.Sensitive Label.Secret < 0)

let join_takes_the_more_restrictive () =
  check "public+sensitive" (Label.join Label.Public Label.Sensitive = Label.Sensitive);
  check "secret+public" (Label.join Label.Secret Label.Public = Label.Secret);
  check "internal+internal" (Label.join Label.Internal Label.Internal = Label.Internal)

let unknown_names_fail_closed_to_secret () =
  check "public" (Label.from_name "public" = Label.Public);
  check "nonsense" (Label.from_name "nonsense" = Label.Secret);
  check "empty" (Label.from_name "" = Label.Secret)

let clearance_maps_type_labels_to_runtime_ceilings () =
  check "public" (Label.ceiling Label.public = Label.Public);
  check "internal" (Label.ceiling Label.internal = Label.Internal);
  check "sensitive" (Label.ceiling Label.sensitive = Label.Sensitive);
  check "secret" (Label.ceiling Label.secret = Label.Secret)

let resource_id_scheme_supports_glob_policies () =
  let space = Space.create "user:alice" "profile" in
  eq_str "resource id" ~expected:"memory/user:alice/profile" (Space.resource_id space);
  eq_str "owner" ~expected:"user:alice" (Space.owner space);
  eq_str "space" ~expected:"profile" (Space.space space);
  eq_str "type" ~expected:"MemorySpace" Space.resource_type;
  eq_str "record id" ~expected:"memory/user:alice/profile/mem-42" (Space.record_resource_id space (Space.id_of_string "mem-42"))

let memory_ids_are_unique_and_monotonic () =
  let a = Space.next_id () and b = Space.next_id () in
  check "distinct" (a <> b);
  check "prefix" (Utf8.starts_with ~prefix:"mem-" a)

let memory_ids_are_not_process_local_counters () =
  let a = Space.next_id () and b = Space.next_id () in
  check "distinct" (a <> b);
  check "ordered within a process" (String.compare a b < 0);
  let hex = some "mem- prefix" (Utf8.strip_prefix ~prefix:"mem-" a) in
  check "40 hex digits" (String.length hex = 40);
  check "hex" (String.for_all (function '0' .. '9' | 'a' .. 'f' -> true | _ -> false) hex);
  check "random tails differ" (String.sub a 28 (String.length a - 28) <> String.sub b 28 (String.length b - 28))

let provenance_drives_birth_label_and_quarantine () =
  check "operator trusted" (not (Record.is_untrusted Record.Operator));
  check "envelope trusted" (not (Record.is_untrusted (Record.Envelope { envelope_id = "e1" })));
  check "raw model text is quarantined" (Record.is_untrusted Record.Model_text);
  check "operator born internal" (Record.default_label Record.Operator = Label.Internal)

let base () : Record.stored =
  { id = "mem-1"; space_id = "memory/user:alice/profile"; kind = Space.Semantic; label = Label.Internal; quarantined = false;
    entities = []; provenance = Record.Operator; governed_source_scope = None; observed_at = at 2024 1 1;
    valid_from = at 2023 1 1; invalid_at = Some (at 2026 1 1); expires_at = Some (at 2027 1 1); purposes = [];
    content = Record.text "Alice lives in Venice" }

let bitemporal_validity_and_expiry () =
  let r = base () in
  check "within validity window" (Record.is_valid_at r (at 2024 6 1));
  check "after invalidation" (not (Record.is_valid_at r (at 2026 6 1)));
  check "before it became true" (not (Record.is_valid_at r (at 2022 1 1)));
  check "not expired" (not (Record.is_expired_at r (at 2026 6 1)));
  check "expired" (Record.is_expired_at r (at 2027 6 1))

let draft_builder_carries_intent () =
  let d =
    Record.draft Space.Profile (Record.text "prefers dark mode") Record.Operator
    |> Record.with_label Label.Sensitive
    |> Record.with_entities [ Record.entity "Alice" "person" ]
    |> Record.for_purposes [ "personalization" ]
  in
  check "label" (d.label = Some Label.Sensitive);
  check "entities" (List.length d.entities = 1);
  check "purposes" (d.purposes = [ "personalization" ])

let assemble id scope text =
  Record.assemble ~id ~space_id:"memory/user:alice/profile" ~kind:Space.Semantic ~label:Label.Internal ~quarantined:false
    ~entities:[] ~provenance:Record.Operator ~governed_source_scope:scope ~observed_at:(at 2024 1 1)
    ~valid_from:(at 2024 1 1) ~expires_at:None ~purposes:[] ~content:(Record.text text)

let governed_scope_is_optional_and_round_trips_for_trusted_stores () =
  let local_json = Record.stored_to_json (assemble "mem-local" None "local") in
  check "no scope key" (Json.get "governed_source_scope" local_json = None);
  let decoded = ok "decode local" (Serde.run Record.stored_of_json local_json) in
  check "no scope" (decoded.governed_source_scope = None);
  let scope = ok "scope" (Scope.of_digest ("sha256:" ^ String.make 64 'a')) in
  let governed = assemble "mem-governed" (Some scope) "governed" in
  let decoded = ok "decode governed" (Serde.run Record.stored_of_json (Record.stored_to_json governed)) in
  check "scope survives" (decoded.governed_source_scope = Some scope)

let scope_of hex = "sha256:" ^ String.make 64 hex

let scope_accepts_only_canonical_lowercase_sha256 () =
  let canonical = scope_of 'a' in
  let parsed = ok "parse" (Scope.of_digest canonical) in
  eq_str "as_str" ~expected:canonical (Scope.to_string parsed);
  check "serde" (Serde.of_string Record.scope_of_json (Printf.sprintf "%S" canonical) = Ok parsed);
  List.iter
    (fun invalid ->
      check ("reject " ^ invalid) (Result.is_error (Scope.of_digest invalid));
      check ("serde reject " ^ invalid) (Result.is_error (Serde.of_string Record.scope_of_json (Printf.sprintf "%S" invalid))))
    [ "sha256:abc"; "sha512:" ^ String.make 64 'a'; "sha256:" ^ String.make 64 'A'; "sha256:" ^ String.make 64 'a' ^ " " ]

let draft_digest_is_stable_and_binds_the_exact_draft () =
  let d = Record.draft Space.Semantic (Record.text "governed fact") Record.Operator in
  let first = Governed.draft_digest d in
  eq_str "stable" ~expected:first (Governed.draft_digest d);
  let changed = Record.draft Space.Semantic (Record.text "different fact") Record.Operator in
  check "binds the draft" (Governed.draft_digest changed <> first);
  check "canonical" (Scope.is_canonical_sha256 first)

(* Port-only: the primitives Rust gets from sha2 and chrono. *)
let sha256_matches_fips_vectors () =
  eq_str "empty" ~expected:"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" (Sha256.digest_hex "");
  eq_str "abc" ~expected:"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" (Sha256.digest_hex "abc");
  eq_str "two blocks" ~expected:"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    (Sha256.digest_hex "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
  eq_str "million a" ~expected:"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    (Sha256.digest_hex (String.make 1_000_000 'a'))

let timestamps_use_chrono_serde_form () =
  eq_str "epoch" ~expected:"1970-01-01T00:00:00Z" (Time.to_string Time.unix_epoch);
  eq_str "millis" ~expected:"2024-01-01T00:00:00.500Z" (Time.to_string (Time.make ~sec:(1704067200L) ~nsec:500_000_000));
  eq_str "micros" ~expected:"2024-01-01T00:00:00.000001Z" (Time.to_string (Time.make ~sec:(1704067200L) ~nsec:1000));
  eq_str "nanos" ~expected:"2024-01-01T00:00:00.000000001Z" (Time.to_string (Time.make ~sec:(1704067200L) ~nsec:1));
  eq_str "rfc3339" ~expected:"2024-01-01T00:00:00+00:00" (Time.to_rfc3339 (at 2024 1 1));
  check "parse nanos" (Time.parse "2024-01-01T00:00:00.000000001Z" = Some (Time.make ~sec:(1704067200L) ~nsec:1));
  check "parse offset" (Time.parse "2024-01-01T01:00:00+01:00" = Some (at 2024 1 1));
  check "reject garbage" (Time.parse "yesterday" = None);
  check "before epoch" (Time.to_string (Time.make ~sec:(-1L) ~nsec:0) = "1969-12-31T23:59:59Z");
  check "ordering" (Time.lt (Time.make ~sec:(5L) ~nsec:0) (Time.add_nanos (Time.make ~sec:(5L) ~nsec:0) 1))

let tests =
  [ ("label_order_is_least_to_most_restrictive", label_order_is_least_to_most_restrictive);
    ("join_takes_the_more_restrictive", join_takes_the_more_restrictive);
    ("unknown_names_fail_closed_to_secret", unknown_names_fail_closed_to_secret);
    ("clearance_maps_type_labels_to_runtime_ceilings", clearance_maps_type_labels_to_runtime_ceilings);
    ("resource_id_scheme_supports_glob_policies", resource_id_scheme_supports_glob_policies);
    ("memory_ids_are_unique_and_monotonic", memory_ids_are_unique_and_monotonic);
    ("memory_ids_are_not_process_local_counters", memory_ids_are_not_process_local_counters);
    ("provenance_drives_birth_label_and_quarantine", provenance_drives_birth_label_and_quarantine);
    ("bitemporal_validity_and_expiry", bitemporal_validity_and_expiry);
    ("draft_builder_carries_intent", draft_builder_carries_intent);
    ("governed_scope_is_optional_and_round_trips_for_trusted_stores", governed_scope_is_optional_and_round_trips_for_trusted_stores);
    ("scope_accepts_only_canonical_lowercase_sha256", scope_accepts_only_canonical_lowercase_sha256);
    ("draft_digest_is_stable_and_binds_the_exact_draft", draft_digest_is_stable_and_binds_the_exact_draft);
    ("sha256_matches_fips_vectors", sha256_matches_fips_vectors);
    ("timestamps_use_chrono_serde_form", timestamps_use_chrono_serde_form) ]
