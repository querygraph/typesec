(* Every error a vault operation can return (`error.rs`, `store.rs`,
   `governed.rs`, `cognition/types.rs`, `cognition/recovery.rs`), with the
   Rust `Display` text. *)

type store = Unsupported | Backend of string

let store_to_string = function
  | Unsupported -> "store operation not supported by this backend"
  | Backend m -> "store backend error: " ^ m

(* `GovernedSourceVerificationError`: one fixed failure. *)
type governed = Governed_unavailable

let governed_to_string Governed_unavailable = "governed source verification is unavailable"

(* `CognitionApplyError`. *)
type apply =
  | Policy_unavailable
  | Authority_verifier_unavailable
  | Unsupported_schema of int
  | Invalid_binding of string
  | Missing_binding
  | Binding_mismatch of string
  | Missing_purpose
  | Invalid_source_set of string
  | Invalid_source of { id : Space.id; reason : string }
  | Source_manifest_mismatch
  | Joined_label_mismatch
  | Source_scope_mismatch
  | Invalid_plan of string
  | Limit_exceeded of string
  | Serialization of string
  | Authority

let apply_to_string = function
  | Policy_unavailable -> "cognition application requires a configured policy engine"
  | Authority_verifier_unavailable -> "cognition application requires a configured authority verifier"
  | Unsupported_schema v -> Printf.sprintf "unsupported cognition proposal schema %d" v
  | Invalid_binding f -> "invalid cognition binding field: " ^ f
  | Missing_binding -> "cognition proposal is not bound to governed authority"
  | Binding_mismatch f -> "cognition binding mismatch: " ^ f
  | Missing_purpose -> "cognition application requires request purpose"
  | Invalid_source_set m -> "invalid cognition source set: " ^ m
  | Invalid_source { id; reason } -> Printf.sprintf "cognition source '%s' is ineligible: %s" id reason
  | Source_manifest_mismatch -> "cognition source manifest changed"
  | Joined_label_mismatch -> "cognition source label join changed"
  | Source_scope_mismatch -> "cognition sources do not match the required governed scope"
  | Invalid_plan m -> "invalid cognition plan: " ^ m
  | Limit_exceeded l -> "cognition safety limit exceeded: " ^ l
  | Serialization m -> "cognition canonicalization failed: " ^ m
  | Authority -> "cognition authority revalidation failed"

(* `CognitionCommitError`. *)
type commit = Stale_source of Space.id | Idempotency_conflict | Invalid_outcome | Commit_store of store

let commit_to_string = function
  | Stale_source id -> Printf.sprintf "cognition source '%s' changed before commit" id
  | Idempotency_conflict -> "cognition idempotency key already belongs to another proposal"
  | Invalid_outcome -> "cognition backend returned an invalid commit outcome"
  | Commit_store e -> store_to_string e

(* `CognitionRecoveryError`. *)
type recovery = Recovery_policy_unavailable | Invalid_request | Unavailable

let recovery_to_string = function
  | Recovery_policy_unavailable -> "cognition outcome recovery requires a configured policy engine"
  | Invalid_request -> "cognition outcome recovery request is not canonical"
  | Unavailable -> "completed cognition outcome is unavailable"

(* `MemoryError`. *)
type t =
  | Space_mismatch of { capability_space : string; target_space : string }
  | Capability of Typesec.Capability.use_error
  | Not_found of string
  | Policy_denied of { action : string; detail : string }
  | Above_ceiling of { id : string; label : string; ceiling : string }
  | Governed_source_verification of governed
  | Governed_source_scope_mismatch
  | Already_invalidated of string
  | Disjoint_source_purposes
  | Store of store
  | Cognition of apply
  | Cognition_commit of commit
  | Cognition_recovery of recovery

let to_string = function
  | Space_mismatch { capability_space; target_space } ->
      Printf.sprintf "capability covers space '%s', not '%s'" capability_space target_space
  | Capability e -> "capability is not usable: " ^ Typesec.Capability.use_error_to_string e
  | Not_found id -> Printf.sprintf "no such record '%s' in this space" id
  | Policy_denied { action; detail } -> Printf.sprintf "policy denied '%s' at use time: %s" action detail
  | Above_ceiling { id; label; ceiling } ->
      Printf.sprintf "record '%s' is labeled %s \xe2\x80\x94 above the recall ceiling %s" id label ceiling
  | Governed_source_verification e -> governed_to_string e
  | Governed_source_scope_mismatch -> "memory sources do not match the required governed scope"
  | Already_invalidated id -> Printf.sprintf "record '%s' is already invalidated" id
  | Disjoint_source_purposes -> "consolidation sources share no permitted purpose"
  | Store e -> store_to_string e
  | Cognition e -> apply_to_string e
  | Cognition_commit e -> commit_to_string e
  | Cognition_recovery e -> recovery_to_string e

(* The Python binding raises PermissionError for authorization failures and
   ValueError for everything else. *)
let is_permission_error = function
  | Space_mismatch _ | Capability _ | Policy_denied _ | Above_ceiling _ -> true
  | _ -> false

(* `?` conversions. *)
let of_store r = Result.map_error (fun e -> Store e) r
let of_apply r = Result.map_error (fun e -> Cognition e) r
let of_commit r = Result.map_error (fun e -> Cognition_commit e) r
let of_governed r = Result.map_error (fun e -> Governed_source_verification e) r
