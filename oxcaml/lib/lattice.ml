(* `LatticeEngine`: promote a non-Allow when a strictly higher permission is
   granted. The inner engine audits nothing itself; minting audits the
   promoted decision once, as in Rust. *)

let implication_pairs = Perm.edges
let implied_by permission = List.filter_map (fun (hi, lo) -> if lo = permission then Some hi else None) Perm.edges

let engine (inner : Policy.engine) : Policy.engine =
  {
    check_with_context =
      (fun ~subject ~action ~resource ctx ->
        match Policy.check inner ~subject ~action ~resource ctx with
        | Policy.Allow -> Policy.Allow
        | original ->
            let promoted higher = Policy.check inner ~subject ~action:higher ~resource ctx = Policy.Allow in
            if List.exists promoted (implied_by action) then Policy.Allow else original);
  }
