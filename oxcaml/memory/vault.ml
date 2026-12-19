(* `MemoryVault`, the capability-gated front door to a store (`vault.rs`).

   Every application operation takes a capability for exactly one space,
   checks it covers the target and is active, re-checks a configured policy
   engine under the request context, then runs the store operation and
   emits an audit event. ['k] records whether the store is transactional
   (only a [transactional t] can apply cognition). *)

open Typesec
module VT = Vault_types

type plain
type transactional

(* Like the store, the selector is configured by the owner of the data.
   It may propose IDs in rank order. Only the vault can release a hit. *)
type content_search =
  Visibility.t -> Record.stored list -> ceiling:Label.t -> limit:int -> Space.id list

type 'k t = {
  store : Store.t;
  content_search : content_search option;
  commit : Prepared.commit_store option; (* [Some] exactly for [transactional] *)
  engine : Policy.engine option;
  index : Index.t option;
  index_outbox : Index.outbox option;
  cognition_authority : Cognition_types.authority_verifier option;
  governed_source_verifier : Governed.verifier option;
}

type 'p cap = ('p, Space.resource) Capability.t

let with_store store commit =
  { store; commit; content_search = None; engine = None; index = None; index_outbox = None;
    cognition_authority = None; governed_source_verifier = None }

let create (store : Store.t) : plain t = with_store store None
let create_with_content_search search store = { (create store) with content_search = Some search }
let create_transactional (cs : Prepared.commit_store) : transactional t = with_store cs.base (Some cs)
let with_policy engine v = { v with engine = Some engine }
let with_index index v = { v with index = Some index }
let with_index_outbox outbox v = { v with index_outbox = Some outbox }
let with_cognition_authority verifier v = { v with cognition_authority = Some verifier }
let with_governed_source_verifier verifier v = { v with governed_source_verifier = Some verifier }
let store v = v.store
let has_policy v = v.engine <> None

(* ---- audit ------------------------------------------------------------- *)

type audit_event = { action : string; subject : string; space : string; detail : string }

let audit_sinks : (audit_event -> unit) list Atomic.t = Atomic.make []

let add_audit_sink f =
  let rec go () = let cur = Atomic.get audit_sinks in if not (Atomic.compare_and_set audit_sinks cur (f :: cur)) then go () in
  go ()

let audit action subject (space : Space.t) detail =
  let e = { action; subject; space = Space.resource_id space; detail } in
  List.iter (fun f -> f e) (Atomic.get audit_sinks)

(* ---- authorization ----------------------------------------------------- *)

let ( let* ) = Result.bind

let authorize v (space : Space.t) (cap : 'p cap) (ctx : Policy.context) : (unit, Error.t) result =
  let target = Space.resource_id space in
  if Capability.resource_id cap <> target then
    Error (Error.Space_mismatch { capability_space = Capability.resource_id cap; target_space = target })
  else
    let* () = Result.map_error (fun e -> Error.Capability e) (Capability.ensure_active cap) in
    match v.engine with
    | None -> Ok ()
    | Some engine -> (
        let action = Capability.permission_name cap in
        match Policy.check engine ~subject:(Capability.subject cap) ~action ~resource:target ctx with
        | Policy.Allow -> Ok ()
        | other -> Error (Error.Policy_denied { action; detail = Policy.to_string other }))

let fetch_in_space v (space : Space.t) id : (Record.stored, Error.t) result =
  match v.store.get id with
  | Error e -> Error (Error.Store e)
  | Ok (Some r) when r.space_id = Space.resource_id space -> Ok r
  | Ok _ -> Error (Error.Not_found id)

let fetch_candidates v space ids =
  List.fold_left
    (fun acc id ->
      let* acc = acc in
      match fetch_in_space v space id with
      | Ok r -> Ok (r :: acc)
      | Error (Error.Not_found _) -> Ok acc
      | Error e -> Error e)
    (Ok []) ids
  |> Result.map List.rev

(* ---- record assembly --------------------------------------------------- *)

let build_record_with_id_at_and_scope (space : Space.t) (d : Record.draft) label_floor id now scope : Record.stored =
  let birth = Record.default_label d.provenance in
  let quarantined = Record.is_untrusted d.provenance in
  (* a trusted source's declared label is authoritative; an untrusted one
     may only raise above its birth floor *)
  let label =
    if quarantined then match d.label with Some c -> Label.join c birth | None -> birth
    else Option.value d.label ~default:birth
  in
  let label = match label_floor with Some f -> Label.join label f | None -> label in
  Record.assemble ~id ~space_id:(Space.resource_id space) ~kind:d.kind ~label ~quarantined ~entities:d.entities
    ~provenance:d.provenance ~governed_source_scope:scope ~observed_at:now
    ~valid_from:(Option.value d.valid_from ~default:now) ~expires_at:d.expires_at ~purposes:d.purposes ~content:d.content

let build_record_with_id_at space d floor id now = build_record_with_id_at_and_scope space d floor id now None
let build_record_with_id space d floor id = build_record_with_id_at space d floor id (Time.now ())

(* ---- index maintenance (best effort) ----------------------------------- *)

let queue_index_repair v m = match v.index_outbox with Some o -> ignore (o.push m) | None -> ()

let index_record v id label text =
  match v.index with
  | Some ix -> (match ix.index id label text with Ok () -> () | Error _ -> queue_index_repair v (Index.Upsert id))
  | None -> ()

let unindex_record v id =
  match v.index with
  | Some ix -> (match ix.remove id with Ok () -> () | Error _ -> queue_index_repair v (Index.Remove id))
  | None -> ()

let unsupported = Error (Error.Store Error.Unsupported)
let index_backend e = Error.Store (Error.Backend (Index.error_to_string e))

let repair_index v space (cap : Perm.write cap) ctx : (int, Error.t) result =
  let* () = authorize v space cap ctx in
  match (v.index, v.index_outbox) with
  | None, _ | _, None -> unsupported
  | Some ix, Some outbox ->
      let* pending = Result.map_error index_backend (outbox.pending ()) in
      let* repaired =
        List.fold_left
          (fun acc m ->
            let* n = acc in
            let result =
              match m with
              | Index.Upsert id -> (
                  match fetch_in_space v space id with
                  | Ok r when r.invalid_at = None -> ix.index id r.label r.content.text
                  | _ -> ix.remove id)
              | Index.Remove id -> ix.remove id
            in
            if Result.is_ok result then
              let* () = Result.map_error index_backend (outbox.ack m) in
              Ok (n + 1)
            else Ok n)
          (Ok 0) pending
      in
      audit "memory:index_repair" (Capability.subject cap) space (Printf.sprintf "repaired=%d" repaired);
      Ok repaired

(* ---- writes ------------------------------------------------------------ *)

let persist_new_record v space cap (r : Record.stored) action =
  let* () = Error.of_store (v.store.put r) in
  index_record v r.id r.label r.content.text;
  audit action (Capability.subject cap) space
    (Printf.sprintf "id=%s label=%s quarantined=%b" r.id (Label.name r.label) r.quarantined);
  Ok r.id

let remember v space (cap : Perm.write cap) (d : Record.draft) : (Space.id, Error.t) result =
  let* () = authorize v space cap Policy.empty_context in
  persist_new_record v space cap (build_record_with_id space d None (Space.next_id ())) "memory:write"

let remember_governed v space (cap : Perm.write cap) (d : Record.draft) (scope : Scope.t) (evidence : string)
    (context : Policy.context) : (Space.id, Error.t) result =
  let* () = authorize v space cap context in
  let* () = Error.of_governed (Governed.validate_evidence_budget evidence) in
  let* verifier = Option.to_result ~none:(Error.Governed_source_verification Error.Governed_unavailable) v.governed_source_verifier in
  let draft_digest = Governed.draft_digest d in
  let* () =
    Error.of_governed
      (verifier.verify
         { scope; subject = Capability.subject cap; space_id = Space.resource_id space; context; evidence; draft_digest })
  in
  let r = build_record_with_id_at_and_scope space d None (Space.next_id ()) (Time.now ()) (Some scope) in
  persist_new_record v space cap r "memory:governed_write"

(* ---- reads ------------------------------------------------------------- *)

let read_audit action cap space detail_prefix (hits, redacted) =
  audit action (Capability.subject cap) space
    (Printf.sprintf "%s hits=%d redacted=%d" detail_prefix (List.length hits) (List.length redacted))

let recall_at v space (cap : Perm.read cap) (q : VT.recall_query) (ctx : Policy.context) ceiling =
  let* () = authorize v space cap ctx in
  let now = Time.now () in
  let sq = VT.to_store_query q (Space.resource_id space) (Option.to_list ctx.purpose) in
  (* the cap applies after retention and purpose checks, so hidden records
     cannot consume visible slots *)
  let sq = { sq with valid_at = Some (Option.value q.valid_at ~default:now); limit = None } in
  let* records = Error.of_store (v.store.query sq) in
  let vis =
    Visibility.create ~space_id:(Space.resource_id space) ~purpose:ctx.purpose
      ~valid_at:(Option.value q.valid_at ~default:now) ~retention_at:now ~include_quarantined:q.include_quarantined
  in
  let content = q.text_contains <> None || q.entity <> None in
  let* result =
    match content, v.content_search with
    | true, Some select ->
        let limit = max 0 (Option.value q.limit ~default:max_int) in
        let ids = select vis records ~ceiling ~limit in
        Visibility.checked_hits records vis ceiling limit ids
    | _ ->
        let above = if content then Visibility.Suppress else Visibility.Report in
        Ok (Visibility.split_visible records vis ceiling q.limit above)
  in
  read_audit "memory:read" cap space ("ceiling=" ^ Label.name ceiling) result;
  Ok result

let recall v space cap q ctx (clearance : 'l Label.clearance) : ('l VT.recall, Error.t) result =
  let ceiling = Label.ceiling clearance in
  let* hits, redacted = recall_at v space cap q ctx ceiling in
  Ok { VT.hits; redacted; ceiling }

let dedup ids = List.rev (List.fold_left (fun acc id -> if List.mem id acc then acc else id :: acc) [] ids)

let read_candidates v space cap ids ~valid_at ~ceiling ~ctx ~above =
  let* records = fetch_candidates v space ids in
  let vis =
    Visibility.create ~space_id:(Space.resource_id space) ~purpose:ctx.Policy.purpose ~valid_at ~retention_at:(Time.now ())
      ~include_quarantined:false
  in
  ignore cap;
  Ok (Visibility.split_visible records vis ceiling None above)

let recall_ids_at v space (cap : Perm.read cap) ids at ceiling ctx =
  let* () = authorize v space cap ctx in
  let* result = read_candidates v space cap (dedup ids) ~valid_at:at ~ceiling ~ctx ~above:Visibility.Report in
  read_audit "memory:read_candidates" cap space ("ceiling=" ^ Label.name ceiling) result;
  Ok result

let recall_neighborhood v space (cap : Perm.read cap) entity hops ceiling ctx =
  let* () = authorize v space cap ctx in
  let* ids = Error.of_store (v.store.neighborhood entity hops) in
  let* result = read_candidates v space cap ids ~valid_at:(Time.now ()) ~ceiling ~ctx ~above:Visibility.Suppress in
  read_audit "memory:read_graph" cap space (Printf.sprintf "hops=%d" hops) result;
  Ok result

let recall_semantic v space (cap : Perm.read cap) query_text limit ceiling ctx =
  let* () = authorize v space cap ctx in
  let* ix = Option.to_result ~none:(Error.Store Error.Unsupported) v.index in
  let* ids = Result.map_error index_backend (ix.search query_text limit) in
  let* result = read_candidates v space cap ids ~valid_at:(Time.now ()) ~ceiling ~ctx ~above:Visibility.Suppress in
  read_audit "memory:read_semantic" cap space (Printf.sprintf "limit=%d" limit) result;
  Ok result

let reveal_up_to v space (cap : 'p cap) id ctx ceiling : (Record.content, Error.t) result =
  let* () = authorize v space cap ctx in
  let* r = fetch_in_space v space id in
  let now = Time.now () in
  let vis =
    Visibility.create ~space_id:(Space.resource_id space) ~purpose:ctx.Policy.purpose ~valid_at:now ~retention_at:now
      ~include_quarantined:false
  in
  if Visibility.check vis r <> Ok () then Error (Error.Not_found id)
  else if not (Label.le r.label ceiling) then
    Error (Error.Above_ceiling { id; label = Label.name r.label; ceiling = Label.name ceiling })
  else begin
    audit "memory:reveal" (Capability.subject cap) space
      (Printf.sprintf "id=%s authority=%s" id (Capability.permission_name cap));
    Ok r.content
  end

(* [CanReadSensitive] clears up to [Sensitive]; [Secret] needs [reveal_secret]. *)
let reveal v space (cap : Perm.read_sensitive cap) id ctx = reveal_up_to v space cap id ctx Label.Sensitive
let reveal_secret v space (cap : Perm.read_secret cap) id ctx = reveal_up_to v space cap id ctx Label.Secret
