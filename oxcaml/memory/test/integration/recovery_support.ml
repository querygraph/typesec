(* tests/cognition_recovery/support.rs: a transactional store that keeps
   every applied cognition outcome, and a fixture whose apply response is
   "lost" so only the proposal digest remains for recovery. *)

open Typesec
open Typesec_memory
open Common

let subject = "did:key:researcher"
let other_subject = "did:key:other"
let purpose = "research"
let job_id = "job-response-loss"

type application = { proposal_digest : string; mutable outcome : Cognition.outcome }

type recovery_store = {
  records : (Space.id, Record.stored) Hashtbl.t;
  applications : (string, application) Hashtbl.t;  (* by canonical key JSON *)
  mutable commit_calls : int;
  mutable recovery_calls : int;
  mutable fail_recovery : bool;
  mutable forced_recovery_status : Cognition.status option;
}

let key_name k = Json.to_string (Cognition.key_to_json k)
let counts s = (s.commit_calls, s.recovery_calls)
let outcome s key = (Hashtbl.find s.applications (key_name key)).outcome
let replace_outcome s key outcome = (Hashtbl.find s.applications (key_name key)).outcome <- outcome
let fail_recovery s fail = s.fail_recovery <- fail
let force_recovery_status s status = s.forced_recovery_status <- status

let validate_sources s prepared =
  List.fold_left
    (fun acc (expected : Cognition.precondition) ->
      Result.bind acc (fun () ->
          match Hashtbl.find_opt s.records expected.p_id with
          | None -> Error (Error.Stale_source expected.p_id)
          | Some current ->
              if Cognition.source_precondition_for_record current <> expected then Error (Error.Stale_source expected.p_id)
              else Ok ()))
    (Ok ()) (Cognition.Prepared.source_preconditions prepared)

let apply_operations s prepared =
  List.fold_left
    (fun acc op ->
      Result.bind acc (fun () ->
          match op with
          | Store.Put record -> Ok (Hashtbl.replace s.records (Record.id record) record)
          | Store.Invalidate { id; at } -> (
              match Hashtbl.find_opt s.records id with
              | None -> Error (Error.Stale_source id)
              | Some r -> Ok (Hashtbl.replace s.records id (Record.with_invalid_at (Some at) r)))))
    (Ok ()) (Cognition.Prepared.operations prepared)

let commit s prepared =
  s.commit_calls <- s.commit_calls + 1;
  Result.bind (validate_sources s prepared) (fun () ->
      Result.map
        (fun () ->
          let audit = Cognition.Prepared.audit prepared and ordinal = s.commit_calls in
          let effect_ = Cognition.Prepared.effect_ prepared in
          let outcome : Cognition.outcome =
            { status = Applied; o_effect = effect_;
              backend_commit_hash = digest (Printf.sprintf "backend commit %d" ordinal);
              prior_version = digest (Printf.sprintf "version %d" (ordinal - 1));
              resulting_version =
                digest (Printf.sprintf "version %d" (match effect_ with Mutated -> ordinal | No_change -> ordinal - 1));
              o_affected_ids = audit.affected_ids; committed_at = Time.add_nanos audit.prepared_at 1_000_000;
              o_audit = audit }
          in
          Hashtbl.replace s.applications
            (key_name (Cognition.Prepared.idempotency_key prepared))
            { proposal_digest = Cognition.Prepared.proposal_digest prepared; outcome };
          outcome)
        (apply_operations s prepared))

let recover s key proposal_digest =
  s.recovery_calls <- s.recovery_calls + 1;
  if s.fail_recovery then Error (Error.Commit_store (Error.Backend "adapter secret: cluster topology"))
  else
    match Hashtbl.find_opt s.applications (key_name key) with
    | None -> Ok None
    | Some a when a.proposal_digest <> proposal_digest -> Error Error.Idempotency_conflict
    | Some a -> Ok (Some { a.outcome with status = Option.value s.forced_recovery_status ~default:Cognition.Already_applied })

let recovery_store () =
  let s =
    { records = Hashtbl.create 8; applications = Hashtbl.create 4; commit_calls = 0; recovery_calls = 0;
      fail_recovery = false; forced_recovery_status = None }
  in
  let base =
    Store.make
      ~put:(fun r -> Ok (Hashtbl.replace s.records (Record.id r) r))
      ~get:(fun id -> Ok (Hashtbl.find_opt s.records id))
      ~query:(fun q -> Ok (List.filter (Store.matches q) (List.of_seq (Hashtbl.to_seq_values s.records))))
      ~invalidate:(fun id at ->
        match Hashtbl.find_opt s.records id with
        | None -> Error (Error.Backend "record absent")
        | Some r -> Ok (Hashtbl.replace s.records id (Record.with_invalid_at (Some at) r)))
      ~tombstone:(fun id ->
        let present = Hashtbl.mem s.records id in
        Hashtbl.remove s.records id;
        Ok present)
      ()
  in
  (s, { Cognition.base; recover_cognition = recover s; commit_cognition = commit s })

let policy_for space =
  let target = Space.resource_id space in
  let rule who action =
    Printf.sprintf
      "      - type: permission\n        assignee: \"%s\"\n        action: %s\n        target: \"%s\"\n\
      \        constraints:\n          - leftOperand: purpose\n            operator: eq\n            rightOperand: \"%s\"\n"
      who action target purpose
  in
  odrl
    ("policies:\n  - uid: \"policy:cognition-recovery\"\n    type: Set\n    rules:\n" ^ rule subject "read"
   ^ rule subject "write" ^ rule other_subject "write")

let source_record space =
  let json =
    Printf.sprintf
      {|{"id":"mem-source","space_id":%S,"kind":"semantic","label":"internal","quarantined":false,"entities":[],"provenance":{"source":"operator"},"observed_at":"2026-01-01T00:00:00Z","valid_from":"2026-01-01T00:00:00Z","invalid_at":null,"expires_at":null,"purposes":[%S],"content":{"text":"protected source text"}}|}
      (Space.resource_id space) purpose
  in
  match Result.bind (Json.parse json) Record.stored_of_json with Ok r -> r | Error e -> failwith ("stored source fixture: " ^ e)

let binding space source_manifest_digest : Cognition.binding =
  { space_id = Space.resource_id space; subject; purpose; governed_source_scope = None;
    governed_scan_digest = digest "governed scan"; snapshot_digest = digest "snapshot";
    plan_task_digest = digest "plan task"; authorization_receipt_digest = digest "authorization receipt";
    effective_projection = [ "id"; "text" ]; source_manifest_digest; typedid_request_digest = digest "TypeDID request" }

let proposal source (binding : Cognition.binding) effect_ =
  let p =
    Cognition.Proposal.create ~job_id ~input_snapshot:binding.snapshot_digest
      ~source_digest:binding.source_manifest_digest ~algorithm:"marciana.test" ~algorithm_version:"1"
      ~source_ids:[ source ] ~joined_label:Label.Internal
  in
  let p =
    match (effect_ : Cognition.effect_) with
    | Mutated -> Cognition.Proposal.with_plan (Recall.then_ (Recall.Invalidate { ids = [ source ] }) Recall.empty_plan) p
    | No_change -> Cognition.Proposal.with_effect No_change p
  in
  Cognition.Proposal.with_binding binding p

let authority_for (b : Cognition.binding) : Cognition.authority =
  { a_space_id = b.space_id; a_subject = b.subject; a_purpose = b.purpose;
    a_governed_source_scope = b.governed_source_scope; job_id; algorithm = "marciana.test"; algorithm_version = "1";
    a_governed_scan_digest = b.governed_scan_digest; a_snapshot_digest = b.snapshot_digest;
    a_plan_task_digest = b.plan_task_digest; a_authorization_receipt_digest = b.authorization_receipt_digest;
    a_effective_projection = b.effective_projection; a_typedid_request_digest = b.typedid_request_digest;
    policy_decision_id = digest "current policy decision" }

type fixture = {
  store : recovery_store;
  commit_store : Cognition.commit_store;
  policy : Policy.engine;
  authority_calls : int ref;
  space : Space.t;
  context : Policy.context;
  write : Perm.write Vault.cap;
  key : Cognition.key;
  proposal_digest : string;
}

let capability perm policy subject space context = mint perm policy ~context ~subject space

let create effect_ =
  let store, commit_store = recovery_store () in
  let space = Space.create "tenant:acme" "research" in
  let context = ctx ~purpose () in
  let policy = policy_for space in
  let read = capability Perm.read policy subject space context in
  let write = capability Perm.write policy subject space context in
  let source = source_record space in
  Check.ok "seed source" (commit_store.base.put source);
  let manifest_vault = Vault.create commit_store.base |> Vault.with_policy policy in
  let manifest =
    ok "authorized source manifest" (Vault.cognition_source_manifest manifest_vault space read [ Record.id source ] context)
  in
  let binding = binding space manifest.digest in
  let authority_calls = ref 0 in
  let evidence = authority_for binding in
  let authority = { Cognition.revalidate = (fun _ _ -> incr authority_calls; Ok evidence) } in
  let proposal = proposal (Record.id source) binding effect_ in
  let proposal_digest = Check.ok "proposal digest" (Cognition.Proposal.canonical_digest proposal) in
  let apply_vault =
    Vault.create_transactional commit_store |> Vault.with_policy policy |> Vault.with_cognition_authority authority
  in
  (* The response is intentionally discarded: only its canonical proposal
     identity remains at the recovery caller. *)
  let lost = ok "initial cognition commit" (Vault.apply_cognition apply_vault space write proposal context) in
  Check.check "initial status Applied" (lost.status = Applied);
  let key =
    Check.ok "scoped cognition key"
      (Cognition.key_for_authority ~space_id:(Space.resource_id space) ~subject ~purpose ~job_id)
  in
  { store; commit_store; policy; authority_calls; space; context; write; key; proposal_digest }

let fixture () = create Cognition.Mutated
let fixture_no_change () = create Cognition.No_change

(* Historical recovery deliberately has no mutation-authority adapter. *)
let vault f = Vault.create_transactional f.commit_store |> Vault.with_policy f.policy

let recover f =
  Vault.recover_cognition_outcome (vault f) f.space f.write ~job_id ~proposal_digest:f.proposal_digest f.context
