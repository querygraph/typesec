(* The shared cognition fixture (`cognition/tests.rs`): an atomic
   transactional test store, a mutable authority verifier, an allow-all
   policy, and the bound proposal builders every cognition test uses. *)

open Typesec
open Check
module C = Cognition_types
module VT = Vault_types

(* ---- AllowPolicy -------------------------------------------------------- *)

let allow_policy : Policy.engine = Policy.of_fun (fun ~subject:_ ~action:_ ~resource:_ _ -> Policy.Allow)

(* ---- MutableAuthority --------------------------------------------------- *)

type authority = { mutable current : C.authority option; mutable calls : int }

let new_authority () = { current = None; calls = 0 }
let set (a : authority) evidence = a.current <- Some evidence
let calls (a : authority) = a.calls

let verifier (a : authority) : C.authority_verifier =
  { revalidate =
      (fun _binding _ctx ->
        a.calls <- a.calls + 1;
        match a.current with Some e -> Ok e | None -> Error C.Authority_unavailable) }

(* ---- TransactionalTestStore --------------------------------------------- *)

type stored_application = { app_proposal_digest : string; app_outcome : C.outcome }

type state = {
  mutable records : (Space.id, Record.stored) Hashtbl.t;
  mutable applications : (C.key * stored_application) list; (* a map keyed by the idempotency key *)
  mutable outbox : Index.mutation list;
  mutable audits : C.audit list;
  mutable version : int;
  mutable fail_precondition_once : bool;
  mutable replace_scope_before_precondition : Scope.t option;
  mutable preflight_outcome_mutation : (C.outcome -> C.outcome) option;
  mutable commit_outcome_mutation : (C.outcome -> C.outcome) option;
  mutable recovery_calls : int;
  mutable get_calls : int;
  mutable last_prepared_shape : (C.effect_ * int * int * int) option;
}

let new_state () =
  { records = Hashtbl.create 16; applications = []; outbox = []; audits = []; version = 0; fail_precondition_once = false;
    replace_scope_before_precondition = None; preflight_outcome_mutation = None; commit_outcome_mutation = None;
    recovery_calls = 0; get_calls = 0; last_prepared_shape = None }

let record (st : state) id = some ("record " ^ id) (Hashtbl.find_opt st.records id)
let record_count (st : state) = Hashtbl.length st.records

(* ---- JSON editing (the tests' serde_json::Value surgery) ---------------- *)

type seg = K of string | I of int

let rec update_path (path : seg list) (f : Json.t -> Json.t) (v : Json.t) : Json.t =
  match (path, v) with
  | [], v -> f v
  | K k :: rest, Json.Object fs ->
      if not (List.mem_assoc k fs) then fail "json path: missing key %s" k;
      Json.Object (List.map (fun (k', x) -> if k' = k then (k', update_path rest f x) else (k', x)) fs)
  | I i :: rest, Json.Array xs -> Json.Array (List.mapi (fun j x -> if j = i then update_path rest f x else x) xs)
  | _ -> fail "json path: not a container"

let remove_key k = function Json.Object fs -> Json.Object (List.remove_assoc k fs) | _ -> fail "json: not an object"

(* `Map::insert`: replace in place, or append. *)
let insert_key k value = function
  | Json.Object fs when List.mem_assoc k fs -> Json.Object (List.map (fun (k', x) -> if k' = k then (k', value) else (k', x)) fs)
  | Json.Object fs -> Json.Object (fs @ [ (k, value) ])
  | _ -> fail "json: not an object"

(* Replace a stored record's governed scope through its serde form. *)
let with_scope_via_json (scope : Scope.t option) (r : Record.stored) : Record.stored =
  let encoded = Record.stored_to_json r in
  let encoded =
    match scope with
    | Some s -> insert_key "governed_source_scope" (Json.String (Scope.to_string s)) encoded
    | None -> remove_key "governed_source_scope" encoded
  in
  Record.stored_of_json encoded

let find_application (st : state) key = List.assoc_opt key st.applications

let base_store (st : state) : Store.t =
  Store.make
    ~put:(fun (r : Record.stored) -> Hashtbl.replace st.records r.id r; Ok ())
    ~get:(fun id -> st.get_calls <- st.get_calls + 1; Ok (Hashtbl.find_opt st.records id))
    ~query:(fun q ->
      let rs = Hashtbl.fold (fun _ r acc -> if Store.matches q r then r :: acc else acc) st.records [] in
      let rs = List.sort (fun (a : Record.stored) b -> String.compare a.id b.id) rs in
      Ok (match q.limit with Some n -> List.filteri (fun i _ -> i < n) rs | None -> rs))
    ~invalidate:(fun id at ->
      match Hashtbl.find_opt st.records id with
      | Some r -> Hashtbl.replace st.records id { r with invalid_at = Some at }; Ok ()
      | None -> Error (Error.Backend ("no record " ^ id)))
    ~tombstone:(fun id -> let had = Hashtbl.mem st.records id in Hashtbl.remove st.records id; Ok had)
    ()

let recover_cognition (st : state) key proposal_digest =
  st.recovery_calls <- st.recovery_calls + 1;
  match find_application st key with
  | None -> Ok None
  | Some previous when previous.app_proposal_digest <> proposal_digest -> Error Error.Idempotency_conflict
  | Some previous ->
      let recovered = { previous.app_outcome with status = C.Already_applied } in
      Ok (Some (match st.preflight_outcome_mutation with Some m -> m recovered | None -> recovered))

let commit_cognition (st : state) (commit : Prepared.t) : (C.outcome, Error.commit) result =
  let ( let* ) = Result.bind in
  match find_application st (Prepared.idempotency_key commit) with
  | Some previous ->
      if previous.app_proposal_digest <> Prepared.proposal_digest commit then Error Error.Idempotency_conflict
      else Ok { previous.app_outcome with status = C.Already_applied }
  | None ->
      let preconditions = Prepared.source_preconditions commit in
      st.last_prepared_shape <-
        Some
          ( Prepared.effect_ commit, List.length preconditions, List.length (Prepared.operations commit),
            List.length (Prepared.index_outbox commit) );
      let first_source () = (List.hd preconditions).C.p_id in
      if st.fail_precondition_once then (
        st.fail_precondition_once <- false;
        Error (Error.Stale_source (first_source ())))
      else begin
        (match st.replace_scope_before_precondition with
         | Some scope ->
             st.replace_scope_before_precondition <- None;
             let id = first_source () in
             Hashtbl.replace st.records id (with_scope_via_json (Some scope) (record st id))
         | None -> ());
        let* () =
          List.fold_left
            (fun acc (expected : C.precondition) ->
              let* () = acc in
              match Hashtbl.find_opt st.records expected.p_id with
              | None -> Error (Error.Stale_source expected.p_id)
              | Some current ->
                  if (Apply.source_precondition_for_record current).record_digest <> expected.record_digest then
                    Error (Error.Stale_source expected.p_id)
                  else Ok ())
            (Ok ()) preconditions
        in
        let next = Hashtbl.copy st.records in
        let* () =
          List.fold_left
            (fun acc op ->
              let* () = acc in
              match op with
              | Store.Put (r : Record.stored) -> Hashtbl.replace next r.id r; Ok ()
              | Store.Invalidate { id; at } -> (
                  match Hashtbl.find_opt next id with
                  | Some r -> Hashtbl.replace next id { r with invalid_at = Some at }; Ok ()
                  | None -> Error (Error.Stale_source id)))
            (Ok ()) (Prepared.operations commit)
        in
        let prior = st.version in
        let resulting = match Prepared.effect_ commit with C.Mutated -> prior + 1 | C.No_change -> prior in
        let audit = Prepared.audit commit in
        let outcome =
          { C.status = C.Applied; o_effect = Prepared.effect_ commit;
            backend_commit_hash =
              Printf.sprintf "test-commit-%d-%s" resulting (String.sub (Prepared.proposal_digest commit) 7 12);
            prior_version = string_of_int prior; resulting_version = string_of_int resulting;
            o_affected_ids = audit.affected_ids; committed_at = audit.prepared_at; o_audit = audit }
        in
        st.records <- next;
        st.version <- resulting;
        st.outbox <- st.outbox @ Prepared.index_outbox commit;
        st.audits <- st.audits @ [ audit ];
        st.applications <-
          (Prepared.idempotency_key commit, { app_proposal_digest = Prepared.proposal_digest commit; app_outcome = outcome })
          :: st.applications;
        match st.commit_outcome_mutation with
        | Some m -> st.commit_outcome_mutation <- None; Ok (m outcome)
        | None -> Ok outcome
      end

let commit_store (st : state) : Prepared.commit_store =
  { base = base_store st; recover_cognition = recover_cognition st; commit_cognition = commit_cognition st }

(* ---- helpers ------------------------------------------------------------ *)

let digest value = Sha256.tagged [ value ]

let mint perm ?(subject = "did:key:researcher") (space : Space.t) context : ('p, Space.resource) Capability.t =
  match Capability.mint perm allow_policy ~context ~subject ~resource:(Space.resource_id space) () with
  | Ok c -> c
  | Error _ -> fail "capability"

let authority_for (b : C.binding) : C.authority =
  { a_space_id = b.space_id; a_subject = b.subject; a_purpose = b.purpose; a_governed_source_scope = b.governed_source_scope;
    job_id = "job-42"; algorithm = "marciana.summarize.sail"; algorithm_version = "1";
    a_governed_scan_digest = b.governed_scan_digest; a_snapshot_digest = b.snapshot_digest;
    a_plan_task_digest = b.plan_task_digest; a_authorization_receipt_digest = b.authorization_receipt_digest;
    a_effective_projection = b.effective_projection; a_typedid_request_digest = b.typedid_request_digest;
    policy_decision_id = "policy-decision-7" }

let authority_for_proposal b (p : Proposal.t) =
  { (authority_for b) with job_id = p.job_id; algorithm = p.algorithm; algorithm_version = p.algorithm_version }

(* ---- Fixture ------------------------------------------------------------ *)

type t = {
  store : state;
  cs : Prepared.commit_store;
  vault : Vault.transactional Vault.t;
  authority : authority;
  policy : Policy.engine;
  space : Space.t;
  source : Space.id;
  write : Perm.write Vault.cap;
  context : Policy.context;
  binding : C.binding;
}

let error_text = function Ok _ -> "Ok" | Error e -> Error.to_string e

let create ?scope () =
  let store = new_state () in
  let cs = commit_store store in
  let authority = new_authority () in
  let space = Space.create "tenant:acme" "research" in
  let context = Policy.with_purpose "research" Policy.empty_context in
  let read : Perm.read Vault.cap = mint Perm.read space context in
  let write : Perm.write Vault.cap = mint Perm.write space context in
  let vault =
    Vault.create_transactional cs |> Vault.with_policy allow_policy |> Vault.with_cognition_authority (verifier authority)
  in
  let source = Space.next_id () in
  let draft =
    Record.draft Space.Semantic (Record.text "private source text") Record.Operator
    |> Record.with_label Label.Sensitive |> Record.for_purposes [ "research" ]
  in
  let source_record = Vault.build_record_with_id_at_and_scope space draft None source Time.unix_epoch scope in
  ignore (cs.base.put source_record);
  let manifest =
    match scope with
    | Some s -> Apply.governed_cognition_source_manifest vault space read [ source ] context s
    | None -> Apply.cognition_source_manifest vault space read [ source ] context
  in
  let manifest = ok ~to_string:Error.to_string "source manifest" manifest in
  let binding =
    { C.space_id = Space.resource_id space; subject = "did:key:researcher"; purpose = "research"; governed_source_scope = scope;
      governed_scan_digest = digest "governed scan"; snapshot_digest = digest "snapshot 42";
      plan_task_digest = digest "plan token"; authorization_receipt_digest = digest "authorization receipt";
      effective_projection = [ "id"; "text"; "valid_from" ]; source_manifest_digest = manifest.digest;
      typedid_request_digest = digest "TypeDID request" }
  in
  set authority (authority_for binding);
  { store; cs; vault; authority; policy = allow_policy; space; source; write; context; binding }

let base_proposal (f : t) =
  Proposal.create ~job_id:"job-42" ~input_snapshot:f.binding.snapshot_digest
    ~source_digest:f.binding.source_manifest_digest ~algorithm:"marciana.summarize.sail" ~algorithm_version:"1"
    ~source_ids:[ f.source ] ~joined_label:Label.Sensitive

let proposal (f : t) =
  base_proposal f
  |> Proposal.with_plan
       (VT.then_
          (VT.Supersede
             { superseded = [ f.source ];
               replacement =
                 Record.draft Space.Semantic (Record.text "derived summary") Record.Operator |> Record.with_label Label.Public })
          VT.empty_plan)
  |> Proposal.with_binding f.binding

let no_change_proposal (f : t) =
  base_proposal f |> Proposal.with_effect C.No_change |> Proposal.with_binding f.binding

(* ---- calls and assertions ---------------------------------------------- *)

let apply ?(write : Perm.write Vault.cap option) (f : t) p =
  Apply.apply_cognition f.vault f.space (Option.value write ~default:f.write) p f.context

let applied name r = ok ~to_string:Error.to_string name r
let canonical_digest p = Apply.proposal_canonical_digest p
let digest_ok name p = ok ~to_string:Error.apply_to_string name (canonical_digest p)
let apply_error_text = function Ok _ -> "Ok" | Error e -> Error.apply_to_string e

(* Assert an [Error.apply] equals [expected] exactly. *)
let expect_apply_err name expected r =
  match r with
  | Error e when e = expected -> ()
  | r -> fail "%s: expected %s, got %s" name (Error.apply_to_string expected) (apply_error_text r)

let expect_cognition name expected r =
  match r with
  | Error (Error.Cognition e) when e = expected -> ()
  | r -> fail "%s: expected %s, got %s" name (Error.apply_to_string expected) (error_text r)

let expect_commit name pred r =
  match r with
  | Error (Error.Cognition_commit e) when pred e -> ()
  | r -> fail "%s: unexpected result %s" name (error_text r)

let expect_invalid_outcome name r = expect_commit name (fun e -> e = Error.Invalid_outcome) r
let is_stale = function Error.Stale_source _ -> true | _ -> false
let eq_int name ~expected actual = if expected <> actual then fail "%s: expected %d, got %d" name expected actual
