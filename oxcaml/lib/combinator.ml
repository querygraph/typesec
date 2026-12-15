(* Composing engines (`typesec_core::combinator`). Each strategy is a fold
   over the engines' verdicts that may stop early; the Lean model proves the
   strategies' laws and its goldens are replayed by test/unit.ml. *)

type strategy = Allow_if_all | Allow_if_any | Deny_overrides | Priority_order

let all_delegated = Policy.delegate "composed" "all engines delegated"

(* Combine verdicts produced lazily, in engine order. *)
let combine (strategy : strategy) (verdicts : Policy.result Seq.t) : Policy.result =
  match strategy with
  | Priority_order -> (
      match Seq.find (function Policy.Delegate _ -> false | _ -> true) verdicts with
      | Some r -> r
      | None -> all_delegated)
  | Allow_if_any ->
      let rec go last = function
        | Seq.Nil -> Option.value last ~default:all_delegated
        | Seq.Cons (Policy.Allow, _) -> Policy.Allow
        | Seq.Cons ((Policy.Deny _ as d), rest) -> go (Some d) (rest ())
        | Seq.Cons (Policy.Delegate _, rest) -> go last (rest ())
      in
      go None (verdicts ())
  | Allow_if_all ->
      let definitive, reasons =
        Seq.fold_left
          (fun (def, rs) -> function
            | Policy.Allow -> (true, rs) | Policy.Deny r -> (def, r :: rs) | Policy.Delegate _ -> (def, rs))
          (false, []) verdicts
      in
      if reasons <> [] then Policy.Deny (String.concat "; " (List.rev reasons))
      else if definitive then Policy.Allow
      else all_delegated
  | Deny_overrides ->
      let any_allow, first_deny =
        Seq.fold_left
          (fun (allow, first) -> function
            | Policy.Allow -> (true, first)
            | Policy.Deny r -> (allow, if first = None then Some r else first)
            | Policy.Delegate _ -> (allow, first))
          (false, None) verdicts
      in
      match first_deny with
      | Some r -> Policy.Deny r
      | None -> if any_allow then Policy.Allow else all_delegated

let compose (strategy : strategy) (engines : Policy.engine list) : Policy.engine =
  {
    check_with_context =
      (fun ~subject ~action ~resource ctx ->
        combine strategy (Seq.map (fun e -> Policy.check e ~subject ~action ~resource ctx) (List.to_seq engines)));
  }

(* `CombineStrategy`'s Debug names and its default. *)
let strategy_name = function
  | Allow_if_all -> "AllowIfAll"
  | Allow_if_any -> "AllowIfAny"
  | Deny_overrides -> "DenyOverrides"
  | Priority_order -> "PriorityOrder"

let default_strategy = Priority_order

(* `PolicyEngineBuilder`: engines are evaluated in the order they are added;
   the strategy defaults to PriorityOrder. Pipeline style:
   [builder () |> add_engine a |> add_engine b |> with_strategy s |> build]. *)
type builder = { engines_rev : Policy.engine list; strategy : strategy }

let builder () = { engines_rev = []; strategy = default_strategy }
let add_engine e b = { b with engines_rev = e :: b.engines_rev }
let with_strategy strategy b = { b with strategy }
let build b = compose b.strategy (List.rev b.engines_rev)
