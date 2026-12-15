(* tests/recall_ids.rs *)

open Typesec
open Typesec_memory
open Common

let policy =
  "roles:\n  - name: keeper\n    permissions: [read, write]\n    resources: [\"memory/**\"]\nassignments:\n\
  \  - subject: \"agent:keeper\"\n    roles: [keeper]\n"

let cap perm space = mint perm (rbac policy) ~subject:"agent:keeper" space
let labelled text label = draft text |> Record.with_label label

let candidate_ids_are_deduplicated_and_materialized_through_the_visibility_gate () =
  let vault = in_memory_vault () in
  let space = Space.create "user:alice" "profile" and other_space = Space.create "user:bob" "profile" in
  let write = cap Perm.write space and other_write = cap Perm.write other_space and read = cap Perm.read space in
  let public = ok "public" (Vault.remember vault space write (labelled "coffee price" Label.Public)) in
  let sensitive = ok "sensitive" (Vault.remember vault space write (labelled "private contract" Label.Sensitive)) in
  let other = ok "other" (Vault.remember vault other_space other_write (labelled "other tenant" Label.Public)) in
  let hits, redacted =
    ok "recall_ids_at"
      (Vault.recall_ids_at vault space read [ public; sensitive; public; other ] (Time.now ()) Label.Public (ctx ()))
  in
  Check.check "one hit" (List.length hits = 1);
  Check.eq_str "hit text" ~expected:"coffee price" (List.hd hits).content.text;
  Check.check "one redacted" (List.length redacted = 1);
  Check.check "redacted id" ((List.hd redacted).r_id = sensitive)

let tests =
  [ ( "candidate_ids_are_deduplicated_and_materialized_through_the_visibility_gate",
      candidate_ids_are_deduplicated_and_materialized_through_the_visibility_gate ) ]
