(* `cognition/tests/limits_hardening.rs`. *)

open Typesec
open Check
open Fixture
module C = Cognition_types
module VT = Vault_types

let source_ids (f : t) count = f.source :: List.init (count - 1) (fun i -> Printf.sprintf "mem-%04d" (i + 1))
let fields count = List.init count (Printf.sprintf "field-%04d")
let draft () = Record.draft Space.Semantic (Record.text "derived") Record.Operator
let limit name = Error.Limit_exceeded name

let source_count_is_inclusive_and_rejected_before_store_reads () =
  let f = create () in
  let p = { (proposal f) with source_ids = source_ids f Limits.max_source_count } in
  ignore (digest_ok "exact" p);
  let p = { p with source_ids = p.source_ids @ [ "mem-over-limit" ] } in
  expect_apply_err "over" (limit "source count") (canonical_digest p);
  let before = f.store.get_calls in
  let read : Perm.read Vault.cap = mint Perm.read f.space f.context in
  expect_cognition "manifest" (limit "source count") (Apply.cognition_source_manifest f.vault f.space read p.source_ids f.context);
  eq_int "gets" ~expected:before f.store.get_calls

let source_byte_budget_is_inclusive_and_checked_for_overflow () =
  let exact = Limits.new_budget () in
  check "exact" (Result.is_ok (Limits.try_add exact ~id:"m" ~text:(String.make (Limits.max_source_bytes - 1) 'x')));
  expect_apply_err "exact then empty" (limit "source bytes") (Limits.try_add exact ~id:"m" ~text:"");
  let over = Limits.new_budget () in
  expect_apply_err "over" (limit "source bytes") (Limits.try_add over ~id:"m" ~text:(String.make Limits.max_source_bytes 'x'));
  (* usize::MAX is max_int here: both are the largest representable usage *)
  let overflow = Limits.budget_with_usage ~count:max_int ~bytes:0 in
  expect_apply_err "count overflow" (limit "source count") (Limits.try_add overflow ~id:"m" ~text:"x");
  let overflow = Limits.budget_with_usage ~count:0 ~bytes:max_int in
  expect_apply_err "bytes overflow" (limit "source bytes") (Limits.try_add overflow ~id:"m" ~text:"x")

let projection_and_evidence_counts_are_inclusive () =
  let f = create () in
  let b = { f.binding with effective_projection = fields Limits.max_projection_fields } in
  check "exact projection" (Result.is_ok (Apply.binding_canonical_digest b));
  let b = { b with effective_projection = b.effective_projection @ [ "field-over" ] } in
  expect_apply_err "over projection" (limit "effective projection") (Apply.binding_canonical_digest b);
  let p = { (proposal f) with evidence = List.init Limits.max_evidence_items (fun _ -> "") } in
  ignore (digest_ok "exact evidence" p);
  let p = { p with evidence = "" :: p.evidence } in
  expect_apply_err "over evidence" (limit "evidence count") (canonical_digest p)

let output_step_and_target_limits_are_inclusive () =
  let f = create () in
  let outputs = { (proposal f) with plan = VT.empty_plan; drafts = List.init Limits.max_mutations (fun _ -> draft ()) } in
  ignore (digest_ok "exact outputs" outputs);
  let outputs = { outputs with drafts = draft () :: outputs.drafts } in
  expect_apply_err "over outputs" (limit "mutation count") (canonical_digest outputs);
  let ids = source_ids f Limits.max_mutations in
  let steps =
    { (proposal f) with source_ids = ids; drafts = []; plan = { steps = List.map (fun id -> VT.Invalidate { ids = [ id ] }) ids } }
  in
  ignore (digest_ok "exact steps" steps);
  let steps = { steps with plan = { steps = steps.plan.steps @ [ VT.Invalidate { ids = [ List.hd ids ] } ] } } in
  expect_apply_err "over steps" (limit "plan step count") (canonical_digest steps);
  let targets = { (proposal f) with source_ids = ids; drafts = []; plan = VT.then_ (VT.Invalidate { ids }) VT.empty_plan } in
  ignore (digest_ok "exact targets" targets);
  let targets = { targets with plan = { steps = [ VT.Invalidate { ids = ids @ [ List.hd ids ] } ] } } in
  expect_apply_err "over targets" (limit "mutation target count") (canonical_digest targets)

let total_authoritative_mutations_are_inclusive () =
  let f = create () in
  let target_count = Limits.max_mutations - 1 in
  let ids = source_ids f target_count in
  let p =
    { (proposal f) with
      source_ids = ids;
      drafts = List.init (Limits.max_mutations - target_count) (fun _ -> draft ());
      plan = VT.then_ (VT.Invalidate { ids }) VT.empty_plan }
  in
  ignore (digest_ok "exact" p);
  let p = { p with drafts = draft () :: p.drafts } in
  expect_apply_err "over" (limit "mutation count") (canonical_digest p)

let proposal_identity_limits_are_inclusive_and_fail_before_adapters () =
  let cases : (string * int * (Proposal.t -> string -> Proposal.t) * string) list =
    [ ("job", Limits.max_identity_bytes, (fun p v -> { p with job_id = v }), "job identity");
      ("algorithm", Limits.max_algorithm_bytes, (fun p v -> { p with algorithm = v }), "algorithm identity");
      ("algorithm version", Limits.max_algorithm_bytes, (fun p v -> { p with algorithm_version = v }), "algorithm identity") ]
  in
  List.iter
    (fun (name, maximum, set_field, limit_name) ->
      let f = create () in
      let exact = set_field (proposal f) (String.make maximum 'x') in
      set f.authority (authority_for_proposal f.binding exact);
      ignore (digest_ok ("exact " ^ name ^ " limit") exact);
      ignore (applied ("exact " ^ name ^ " limit") (apply f exact));
      let f = create () in
      let over = set_field (proposal f) (String.make (maximum + 1) 'x') in
      let before_gets = f.store.get_calls in
      expect_cognition ("over-limit " ^ name) (limit limit_name) (apply f over);
      eq_int ("over-limit " ^ name ^ " authority") ~expected:0 (calls f.authority);
      eq_int ("over-limit " ^ name ^ " recovery") ~expected:0 f.store.recovery_calls;
      eq_int ("over-limit " ^ name ^ " gets") ~expected:before_gets f.store.get_calls)
    cases

let wire_length p = String.length (Json.to_string (Proposal.to_json p))

(* A bound proposal whose serde JSON is exactly [Limits.max_proposal_bytes]. *)
let exact_size_proposal f =
  let p = { (proposal f) with evidence = [ "" ] } in
  let base = wire_length p in
  { p with evidence = [ String.make (Limits.max_proposal_bytes - base) 'x' ] }

let proposal_byte_limit_is_inclusive () =
  let f = create () in
  let p = exact_size_proposal f in
  eq_int "exact" ~expected:Limits.max_proposal_bytes (wire_length p);
  ignore (digest_ok "exact" p);
  let p = { p with evidence = [ List.hd p.evidence ^ "x" ] } in
  eq_int "over" ~expected:(Limits.max_proposal_bytes + 1) (wire_length p);
  expect_apply_err "over" (limit "proposal bytes") (canonical_digest p)

let untrusted_json_is_bounded_before_deserialization () =
  let f = create () in
  let p = exact_size_proposal f in
  let encoded = Json.to_string (Proposal.to_json p) in
  eq_int "exact" ~expected:Limits.max_proposal_bytes (String.length encoded);
  let decoded = ok ~to_string:Error.apply_to_string "inclusive raw limit" (Apply.proposal_of_json_string encoded) in
  eq_str "digest" ~expected:(digest_ok "original" p) (digest_ok "decoded" decoded);
  expect_apply_err "over" (limit "proposal bytes") (Apply.proposal_of_json_string (encoded ^ " "))

let tests =
  [ ("source_count_is_inclusive_and_rejected_before_store_reads", source_count_is_inclusive_and_rejected_before_store_reads);
    ("source_byte_budget_is_inclusive_and_checked_for_overflow", source_byte_budget_is_inclusive_and_checked_for_overflow);
    ("projection_and_evidence_counts_are_inclusive", projection_and_evidence_counts_are_inclusive);
    ("output_step_and_target_limits_are_inclusive", output_step_and_target_limits_are_inclusive);
    ("total_authoritative_mutations_are_inclusive", total_authoritative_mutations_are_inclusive);
    ("proposal_identity_limits_are_inclusive_and_fail_before_adapters", proposal_identity_limits_are_inclusive_and_fail_before_adapters);
    ("proposal_byte_limit_is_inclusive", proposal_byte_limit_is_inclusive);
    ("untrusted_json_is_bounded_before_deserialization", untrusted_json_is_bounded_before_deserialization) ]
