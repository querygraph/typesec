(* Consolidation, forgetting and the retention reaper (`vault.rs`). *)

open Typesec
module VT = Vault_types

let ( let* ) = Result.bind

(* Consolidation acts only on still-valid records: an [invalid_at] is
   history and is never rewritten. *)
let live_source (r : Record.stored) = if r.invalid_at <> None then Error (Error.Already_invalidated r.id) else Ok r

(* A summary may serve no purpose its sources could not and may outlive
   none of them. *)
let inherit_source_restrictions (d : Record.draft) (sources : Record.stored list) : (Record.draft, Error.t) result =
  let allowed =
    List.fold_left
      (fun allowed (s : Record.stored) ->
        if s.purposes = [] then allowed
        else match allowed with None -> Some s.purposes | Some cur -> Some (List.filter (fun p -> List.mem p s.purposes) cur))
      (if d.purposes = [] then None else Some d.purposes)
      sources
  in
  let* d =
    match allowed with
    | None -> Ok d
    | Some [] -> Error Error.Disjoint_source_purposes
    | Some ps -> Ok { d with purposes = List.sort_uniq String.compare ps }
  in
  let ceiling =
    List.fold_left
      (fun acc (s : Record.stored) ->
        match (acc, s.expires_at) with None, e -> e | Some a, Some e -> Some (Time.min a e) | a, None -> a)
      None sources
  in
  Ok
    (match ceiling with
     | None -> d
     | Some c -> { d with expires_at = Some (match d.expires_at with Some at -> Time.min at c | None -> c) })

let collect f xs =
  List.fold_left (fun acc x -> let* acc = acc in let* y = f x in Ok (y :: acc)) (Ok []) xs |> Result.map List.rev

(* Supersede records with summaries (labelled at least the join of what they
   replace, quarantined if any source was) or just invalidate them, as one
   store batch. *)
let consolidate (v : 'k Vault.t) space (cap : Perm.write Vault.cap) (plan : VT.plan) : (VT.report, Error.t) result =
  let* () = Vault.authorize v space cap Policy.empty_context in
  let now = Time.now () in
  let* batch, invalidated, created, to_index, to_unindex =
    List.fold_left
      (fun acc step ->
        let* batch, inv, cre, idx, unidx = acc in
        match step with
        | VT.Invalidate { ids } ->
            let* batch, inv =
              List.fold_left
                (fun acc id ->
                  let* batch, inv = acc in
                  let* r = Vault.fetch_in_space v space id in
                  let* _ = live_source r in
                  Ok (Store.Invalidate { id; at = now } :: batch, id :: inv))
                (Ok (batch, inv)) ids
            in
            Ok (batch, inv, cre, idx, unidx)
        | VT.Supersede { superseded; replacement } ->
            let* sources = collect (fun id -> Result.bind (Vault.fetch_in_space v space id) live_source) superseded in
            let join = List.fold_left (fun l (r : Record.stored) -> Label.join l r.label) Label.Public sources in
            let* scope = Result.map_error (fun () -> Error.Governed_source_scope_mismatch) (Governed.unanimous_source_scope sources) in
            let batch = List.fold_left (fun b id -> Store.Invalidate { id; at = now } :: b) batch superseded in
            let inv = List.rev_append superseded inv and unidx = List.rev_append superseded unidx in
            let* replacement = inherit_source_restrictions replacement sources in
            let r = Vault.build_record_with_id_at_and_scope space replacement (Some join) (Space.next_id ()) now scope in
            let r = { r with quarantined = r.quarantined || List.exists (fun (s : Record.stored) -> s.quarantined) sources } in
            Ok (Store.Put r :: batch, inv, r.id :: cre, (r.id, r.label, r.content.text) :: idx, unidx))
      (Ok ([], [], [], [], []))
      plan.steps
  in
  let* () = Error.of_store (v.store.apply_batch (List.rev batch)) in
  List.iter (Vault.unindex_record v) (List.rev to_unindex);
  List.iter (fun (id, label, text) -> Vault.index_record v id label text) (List.rev to_index);
  let report = { VT.invalidated = List.rev invalidated; created = List.rev created } in
  Vault.audit "memory:consolidate" (Capability.subject cap) space
    (Printf.sprintf "invalidated=%d created=%d" (List.length report.invalidated) (List.length report.created));
  Ok report

let in_scope_query space q =
  { (VT.to_store_query q (Space.resource_id space) []) with include_invalidated = true; include_quarantined = true }

(* Destroy records irrevocably. A store failure is an error, not "not
   here": a caller asking to erase data learns the erasure did not happen. *)
let forget (v : 'k Vault.t) space (cap : Perm.delete Vault.cap) (selector : VT.forget_selector) : (VT.tombstone, Error.t) result =
  let* () = Vault.authorize v space cap Policy.empty_context in
  let* ids =
    match selector with
    | VT.Ids ids -> Ok ids
    | VT.Matching q -> Result.map (List.map (fun (r : Record.stored) -> r.id)) (Error.of_store (v.store.query (in_scope_query space q)))
  in
  let* forgotten =
    List.fold_left
      (fun acc id ->
        let* acc = acc in
        let* in_space =
          match Vault.fetch_in_space v space id with Ok _ -> Ok true | Error (Error.Not_found _) -> Ok false | Error e -> Error e
        in
        if not in_space then Ok acc
        else
          let* removed = Error.of_store (v.store.tombstone id) in
          if removed then (Vault.unindex_record v id; Ok (id :: acc)) else Ok acc)
      (Ok []) ids
  in
  let forgotten = List.rev forgotten in
  let at = Time.now () in
  Vault.audit "memory:forget" (Capability.subject cap) space (Printf.sprintf "forgotten=%d" (List.length forgotten));
  Ok { VT.forgotten; at }

(* The retention reaper: forget every record whose deadline has passed. *)
let reap_expired (v : 'k Vault.t) space (cap : Perm.delete Vault.cap) (now : Time.t) : (VT.tombstone, Error.t) result =
  let* () = Vault.authorize v space cap Policy.empty_context in
  let q = { (Store.in_space (Space.resource_id space)) with include_invalidated = true; include_quarantined = true } in
  let* records = Error.of_store (v.store.query q) in
  let expired = List.filter_map (fun (r : Record.stored) -> if Record.is_expired_at r now then Some r.id else None) records in
  let* forgotten =
    List.fold_left
      (fun acc id ->
        let* acc = acc in
        let* removed = Error.of_store (v.store.tombstone id) in
        if removed then (Vault.unindex_record v id; Ok (id :: acc)) else Ok acc)
      (Ok []) expired
  in
  let forgotten = List.rev forgotten in
  Vault.audit "memory:reap" (Capability.subject cap) space (Printf.sprintf "reaped=%d" (List.length forgotten));
  Ok { VT.forgotten; at = now }
