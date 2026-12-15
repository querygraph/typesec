(* crates/typesec-core/src/combinator/tests.rs, through the builder. The
   "async" tests drive the same engines (the port has one check path). *)

open Typesec
open Test_harness

let engine_of strategy engines =
  List.fold_left (fun b e -> Combinator.add_engine e b) (Combinator.builder ()) engines
  |> Combinator.with_strategy strategy |> Combinator.build

let check_ e = Policy.check e ~subject:"s" ~action:"a" ~resource:"r" Policy.empty_context

let run () =
  let open Combinator in
  test "priority_first_allow_wins" (fun () ->
      check "allow" (check_ (engine_of Priority_order [ allow_all; deny_all "second" ]) = Policy.Allow));
  test "priority_skips_delegate" (fun () ->
      check "allow" (check_ (engine_of Priority_order [ delegate_all; allow_all ]) = Policy.Allow));
  test "priority_all_delegate_returns_delegate" (fun () ->
      check "delegate" (is_delegate (check_ (engine_of Priority_order [ delegate_all; delegate_all ]))));
  test "allow_if_all_both_allow" (fun () -> check "allow" (check_ (engine_of Allow_if_all [ allow_all; allow_all ]) = Policy.Allow));
  test "allow_if_all_one_deny_overrides" (fun () ->
      check "deny" (is_deny (check_ (engine_of Allow_if_all [ allow_all; deny_all "no" ]))));
  test "allow_if_all_collects_all_denial_reasons" (fun () ->
      match check_ (engine_of Allow_if_all [ deny_all "first"; deny_all "second" ]) with
      | Policy.Deny r -> check "both reasons" (contains ~sub:"first" r && contains ~sub:"second" r)
      | _ -> fail "expected deny");
  test "allow_if_all_delegate_abstains" (fun () ->
      check "allow" (check_ (engine_of Allow_if_all [ allow_all; delegate_all; allow_all ]) = Policy.Allow));
  test "allow_if_any_single_allow_wins" (fun () ->
      check "allow" (check_ (engine_of Allow_if_any [ deny_all "first"; allow_all ]) = Policy.Allow));
  test "allow_if_any_all_deny_returns_deny" (fun () ->
      check "deny" (is_deny (check_ (engine_of Allow_if_any [ deny_all "one"; deny_all "two" ]))));
  test "deny_overrides_deny_beats_allow" (fun () ->
      check "deny" (is_deny (check_ (engine_of Deny_overrides [ allow_all; deny_all "prohibited" ]))));
  test "deny_overrides_no_deny_allows" (fun () ->
      check "allow" (check_ (engine_of Deny_overrides [ allow_all; delegate_all ]) = Policy.Allow));
  test "deny_overrides_all_delegate_returns_delegate" (fun () ->
      check "delegate" (is_delegate (check_ (engine_of Deny_overrides [ delegate_all ]))));
  test "async_deny_overrides_matches_sync" (fun () ->
      check "deny" (is_deny (check_ (engine_of Deny_overrides [ allow_all; deny_all "prohibited" ]))));
  test "async_priority_skips_delegate" (fun () ->
      check "allow" (check_ (engine_of Priority_order [ delegate_all; allow_all ]) = Policy.Allow));
  test "async_all_delegate_returns_delegate" (fun () ->
      check "delegate" (is_delegate (check_ (engine_of Deny_overrides [ delegate_all ]))));
  test "builder_defaults_to_priority_order" (fun () ->
      eq_str "default" (strategy_name default_strategy) "PriorityOrder";
      let e = Combinator.(builder () |> add_engine (deny_all "first") |> add_engine allow_all |> build) in
      check "first definitive wins" (check_ e = Policy.Deny "first"));
  test "all_delegated_display" (fun () ->
      eq_str "display" (Policy.to_string (check_ (engine_of Priority_order []))) "delegate: composed: all engines delegated");
  test "priority_order_short_circuits" (fun () ->
      let calls = ref 0 in
      let counting = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> incr calls; Policy.Allow) in
      ignore (check_ (engine_of Priority_order [ allow_all; counting ]));
      eq_int "second engine not consulted" !calls 0)
