(* tests/governed_cognition_input.rs *)

open Typesec
open Typesec_memory
open Common

let policy =
  "roles:\n  - name: cognition\n    permissions: [read, write]\n    resources: [\"memory/**\"]\nassignments:\n\
  \  - subject: \"agent:planner\"\n    roles: [cognition]\n"

let cap perm space = mint perm (rbac policy) ~subject:"agent:planner" space
let scope fill = Result.get_ok (Scope.of_digest ("sha256:" ^ String.make 64 fill))
let draft text = Common.draft text |> Record.for_purposes [ "research" ]

let assert_scope_mismatch name = function
  | Error (Error.Cognition Error.Source_scope_mismatch) -> ()
  | _ -> Check.fail "%s: expected SourceScopeMismatch" name

let setup () =
  let space = Space.create "tenant:one" "research" in
  let write = cap Perm.write space and read = cap Perm.read space in
  let vault = in_memory_vault () |> Vault.with_governed_source_verifier allow_governed in
  (space, write, read, vault, ctx ~purpose:"research" ())

let local_and_governed_cognition_inputs_are_fail_closed_and_distinct () =
  let space, write, read, vault, context = setup () in
  let first_scope = scope 'a' and second_scope = scope 'b' in
  let local = ok "local" (Vault.remember vault space write (draft "local")) in
  let governed = ok "governed" (Vault.remember_governed vault space write (draft "governed") first_scope "proof-1" context) in
  let differently_governed =
    ok "other" (Vault.remember_governed vault space write (draft "other scope") second_scope "proof-2" context)
  in
  assert_scope_mismatch "local path, governed source" (Vault.cognition_input_at vault space read [ governed ] context Label.Sensitive);
  let governed_input ids = Vault.governed_cognition_input_at vault space read ids context Label.Sensitive first_scope in
  assert_scope_mismatch "governed path, local source" (governed_input [ local ]);
  assert_scope_mismatch "governed path, other scope" (governed_input [ differently_governed ]);
  assert_scope_mismatch "governed path, mixed" (governed_input [ governed; local ]);
  let input = ok "governed input" (governed_input [ governed ]) in
  Check.check "input scope" (Cognition.Input.governed_source_scope input = Some first_scope);
  Check.eq_str "text" ~expected:"governed" (List.hd (Cognition.Input.memories input)).content.text

let manifest_paths_apply_the_same_exact_scope_rule () =
  let space, write, read, vault, context = setup () in
  let expected = scope 'c' in
  let id = ok "governed" (Vault.remember_governed vault space write (draft "governed") expected "proof" context) in
  assert_scope_mismatch "local manifest" (Vault.cognition_source_manifest vault space read [ id ] context);
  let manifest = ok "manifest" (Vault.governed_cognition_source_manifest vault space read [ id ] context expected) in
  Check.check "manifest id" ((List.hd manifest.sources).p_id = id)

let tests =
  [ ("local_and_governed_cognition_inputs_are_fail_closed_and_distinct", local_and_governed_cognition_inputs_are_fail_closed_and_distinct);
    ("manifest_paths_apply_the_same_exact_scope_rule", manifest_paths_apply_the_same_exact_scope_rule) ]
