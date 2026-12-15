(* tests/cognition_input.rs *)

open Typesec
open Typesec_memory
open Common

let policy =
  "roles:\n  - name: cognition\n    permissions: [read, write]\n    resources: [\"memory/**\"]\nassignments:\n\
  \  - subject: \"agent:planner\"\n    roles: [cognition]\n"

let cap perm space = mint perm (rbac policy) ~subject:"agent:planner" space

let fixture () =
  let space = Space.create "tenant:one" "research" in
  let vault = in_memory_vault () in
  let write = cap Perm.write space and read = cap Perm.read space in
  let id =
    ok "remember"
      (Vault.remember vault space write
         (draft "private source revision" |> Record.with_label Label.Sensitive |> Record.for_purposes [ "research" ]))
  in
  (vault, space, read, id)

let memories_and_manifest_share_the_exact_loaded_revision () =
  let vault, space, read, id = fixture () in
  let input = ok "input" (Vault.cognition_input_at vault space read [ id ] (ctx ~purpose:"research" ()) Label.Sensitive) in
  let memories = Cognition.Input.memories input and manifest = Cognition.Input.manifest input in
  Check.check "one memory" (List.length memories = 1);
  Check.eq_str "text" ~expected:"private source revision" (List.hd memories).content.text;
  let loaded = get_record (Vault.store vault) id in
  Check.check "same revision" (List.hd manifest.sources = Cognition.source_precondition_for_record loaded);
  Check.ok "invalidate" ((Vault.store vault).invalidate id (Time.now ()));
  let changed = get_record (Vault.store vault) id in
  Check.check "revision changed" (List.hd manifest.sources <> Cognition.source_precondition_for_record changed);
  Check.eq_str "snapshot text" ~expected:"private source revision" (List.hd memories).content.text

let cognition_input_requires_purpose_and_clearance_before_reveal () =
  let vault, space, read, id = fixture () in
  (match Vault.cognition_input_at vault space read [ id ] (ctx ()) Label.Sensitive with
   | Error (Error.Cognition Error.Missing_purpose) -> ()
   | _ -> Check.fail "expected MissingPurpose");
  match Vault.cognition_input_at vault space read [ id ] (ctx ~purpose:"research" ()) Label.Public with
  | Error (Error.Above_ceiling _) -> ()
  | _ -> Check.fail "expected AboveCeiling"

let tests =
  [ ("memories_and_manifest_share_the_exact_loaded_revision", memories_and_manifest_share_the_exact_loaded_revision);
    ("cognition_input_requires_purpose_and_clearance_before_reveal", cognition_input_requires_purpose_and_clearance_before_reveal) ]
