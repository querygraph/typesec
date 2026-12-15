(* tests/governed_consolidation.rs *)

open Typesec
open Typesec_memory
open Common

let policy = "roles: [{name: writer, permissions: [write], resources: [\"memory/**\"]}]\nassignments: [{subject: \"agent:writer\", roles: [writer]}]\n"
let capability space = mint Perm.write (rbac policy) ~subject:"agent:writer" space
let scope () = Result.get_ok (Scope.of_digest ("sha256:" ^ String.make 64 'd'))

let supersede superseded text =
  Recall.then_ (Recall.Supersede { superseded; replacement = draft text }) Recall.empty_plan

let supersede_preserves_a_unanimous_governed_scope () =
  let space = Space.create "tenant:one" "research" in
  let capability = capability space and scope = scope () in
  let vault = in_memory_vault () |> Vault.with_governed_source_verifier allow_governed in
  let source = ok "governed" (Vault.remember_governed vault space capability (draft "source") scope "proof" (ctx ())) in
  let report = ok "consolidate" (Vault.consolidate vault space capability (supersede [ source ] "summary")) in
  let replacement = get_record (Vault.store vault) (List.hd report.created) in
  Check.check "scope kept" (Record.governed_source_scope replacement = Some scope)

let supersede_rejects_mixed_scopes_without_partial_mutation () =
  let space = Space.create "tenant:one" "research" in
  let capability = capability space and scope = scope () in
  let vault, len = in_memory_vault_len () in
  let vault = Vault.with_governed_source_verifier allow_governed vault in
  let governed = ok "governed" (Vault.remember_governed vault space capability (draft "governed") scope "proof" (ctx ())) in
  let local = ok "local" (Vault.remember vault space capability (draft "local")) in
  (match Vault.consolidate vault space capability (supersede [ governed; local ] "must not exist") with
   | Error Error.Governed_source_scope_mismatch -> ()
   | _ -> Check.fail "expected GovernedSourceScopeMismatch");
  Check.check "governed untouched" (Record.invalid_at (get_record (Vault.store vault) governed) = None);
  Check.check "local untouched" (Record.invalid_at (get_record (Vault.store vault) local) = None);
  Check.check "no replacement" (len () = 2)

let tests =
  [ ("supersede_preserves_a_unanimous_governed_scope", supersede_preserves_a_unanimous_governed_scope);
    ("supersede_rejects_mixed_scopes_without_partial_mutation", supersede_rejects_mixed_scopes_without_partial_mutation) ]
