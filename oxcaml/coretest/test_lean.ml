(* crates/typesec-core/tests/lean_conformance.rs: replay the Lean model's
   goldens through the builder-composed engine (test/unit.ml replays them
   through [Combinator.combine]). *)

open Typesec
open Test_harness

let json l = match Json.parse l with Ok v -> v | Error e -> failwith e
let get k v = Option.get (Json.get_string k v)

let decision v =
  match get "kind" v with
  | "allow" -> Policy.Allow
  | "deny" -> Policy.Deny (get "reason" v)
  | _ -> (
      match Utf8.split_once ~sep:": " (get "reason" v) with
      | Some (_, why) -> Policy.delegate "engine" why
      | None -> failwith "delegate reason without ': '")

let strategy = function
  | "AllowIfAll" -> Combinator.Allow_if_all
  | "AllowIfAny" -> Combinator.Allow_if_any
  | "DenyOverrides" -> Combinator.Deny_overrides
  | "PriorityOrder" -> Combinator.Priority_order
  | other -> failwith ("unknown strategy " ^ other)

let render = function
  | Policy.Allow -> ("allow", None)
  | Policy.Deny r -> ("deny", Some r)
  | Policy.Delegate d -> ("delegate", Some (Policy.delegation_to_string d))

let fixed r = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> r)

let run () =
  test "combinators_match_lean_model" (fun () ->
      let cases = ref 0 in
      List.iter
        (fun line ->
          let case = json line in
          let inputs = match Json.get "inputs" case with Some (Json.Array a) -> a | _ -> failwith "inputs" in
          let engine =
            List.fold_left (fun b i -> Combinator.add_engine (fixed (decision i)) b) (Combinator.builder ()) inputs
            |> Combinator.with_strategy (strategy (get "strategy" case))
            |> Combinator.build
          in
          let out = Option.get (Json.get "output" case) in
          let expected = (get "kind" out, Json.get_string "reason" out) in
          if render (Policy.check engine ~subject:"s" ~action:"read" ~resource:"r" Policy.empty_context) <> expected then
            fail "case %s" line;
          incr cases)
        (golden_lines "combinators.jsonl");
      eq_int "golden file is complete" !cases 1364);
  test "lattice_matches_lean_model" (fun () ->
      let rows = List.map json (golden_lines "lattice.jsonl") in
      let names = List.filter_map (Json.get_string "permission") rows in
      let edges =
        List.filter_map
          (fun r -> match (Json.get_string "higher" r, Json.get_string "lower" r) with Some h, Some l -> Some (h, l) | _ -> None)
          rows
      in
      check "names in declaration order" (Perm.names = names);
      check "edges in table order" (Lattice.implication_pairs = edges))
