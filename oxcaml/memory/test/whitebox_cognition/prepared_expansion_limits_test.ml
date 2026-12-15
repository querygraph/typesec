(* `cognition/tests/prepared_expansion_limits.rs`. *)

open Check
open Fixture
module VT = Vault_types

let draft () = Record.draft Space.Semantic (Record.text "derived") Record.Operator

let proposal_with_shape (f : t) source_ids output_count =
  { (proposal f) with source_ids; plan = VT.empty_plan; drafts = List.init output_count (fun _ -> draft ()) }

let short_source_ids count = List.init count (Printf.sprintf "mem-lineage-%04d")

let ids_with_total_bytes count total_bytes =
  let base = total_bytes / count and remainder = total_bytes mod count in
  let ids =
    List.init count (fun index ->
        let length = base + if index < remainder then 1 else 0 in
        let suffix = Printf.sprintf "%04x" index in
        check "suffix fits" (String.length suffix <= length);
        String.make (length - String.length suffix) 'x' ^ suffix)
  in
  let ids = List.sort String.compare ids in
  eq_int "total bytes" ~expected:total_bytes (List.fold_left (fun n id -> n + String.length id) 0 ids);
  ids

let replace_nth n f xs = List.mapi (fun i x -> if i = n then f x else x) xs

let assert_rejected_before_adapters (f : t) p expected_limit =
  let before_gets = f.store.get_calls in
  expect_cognition "apply" (Error.Limit_exceeded expected_limit) (apply f p);
  eq_int "authority" ~expected:0 (calls f.authority);
  eq_int "recovery" ~expected:0 f.store.recovery_calls;
  eq_int "gets" ~expected:before_gets f.store.get_calls

let lineage_reference_count_is_inclusive_and_preflighted () =
  let f = create () in
  let exact = proposal_with_shape f (short_source_ids 64) 64 in
  ignore (digest_ok "exact" exact);
  let over = { exact with source_ids = exact.source_ids @ [ "mem-lineage-over" ] } in
  expect_apply_err "over" (Error.Limit_exceeded "lineage reference count") (canonical_digest over);
  assert_rejected_before_adapters f over "lineage reference count"

let lineage_id_bytes_are_inclusive_and_preflighted () =
  let f = create () in
  let exact = proposal_with_shape f (ids_with_total_bytes 1_025 (Limits.max_source_bytes / 2)) 2 in
  ignore (digest_ok "exact" exact);
  let over = { exact with source_ids = replace_nth 0 (fun id -> id ^ "x") exact.source_ids } in
  expect_apply_err "over" (Error.Limit_exceeded "lineage bytes") (canonical_digest over);
  assert_rejected_before_adapters f over "lineage bytes"

let invalidation_only_source_id_bytes_are_inclusive_and_preflighted () =
  let f = create () in
  let exact_ids = ids_with_total_bytes 1_025 Limits.max_source_bytes in
  let invalidated = List.hd exact_ids in
  let exact =
    { (proposal_with_shape f exact_ids 0) with plan = VT.then_ (VT.Invalidate { ids = [ invalidated ] }) VT.empty_plan }
  in
  ignore (digest_ok "exact" exact);
  let over = { exact with source_ids = replace_nth 1 (fun id -> id ^ "x") exact.source_ids } in
  expect_apply_err "over" (Error.Limit_exceeded "source id bytes") (canonical_digest over);
  assert_rejected_before_adapters f over "source id bytes"

let affected_id_bytes_match_the_receipt_boundary () =
  let exact = ids_with_total_bytes 1_025 Limits.max_source_bytes in
  check "exact" (Result.is_ok (Limits.validate_affected_id_budget exact));
  let over = replace_nth 0 (fun id -> id ^ "x") exact in
  expect_apply_err "over" (Error.Limit_exceeded "affected id bytes") (Limits.validate_affected_id_budget over)

(* usize::MAX is max_int: the product must not wrap under the limit. *)
let lineage_arithmetic_overflow_fails_closed () =
  expect_apply_err "references" (Error.Limit_exceeded "lineage reference count")
    (Limits.validate_lineage_dimensions ~source_count:max_int ~source_id_bytes:1 ~output_count:2);
  expect_apply_err "bytes" (Error.Limit_exceeded "lineage bytes")
    (Limits.validate_lineage_dimensions ~source_count:1 ~source_id_bytes:max_int ~output_count:2)

let tests =
  [ ("lineage_reference_count_is_inclusive_and_preflighted", lineage_reference_count_is_inclusive_and_preflighted);
    ("lineage_id_bytes_are_inclusive_and_preflighted", lineage_id_bytes_are_inclusive_and_preflighted);
    ("invalidation_only_source_id_bytes_are_inclusive_and_preflighted", invalidation_only_source_id_bytes_are_inclusive_and_preflighted);
    ("affected_id_bytes_match_the_receipt_boundary", affected_id_bytes_match_the_receipt_boundary);
    ("lineage_arithmetic_overflow_fails_closed", lineage_arithmetic_overflow_fails_closed) ]
