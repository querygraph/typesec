(* tests/graph_recall.rs: end-to-end graph-backed recall (graph-memory). *)

open Typesec
open Typesec_memory
open Common

let policy =
  "roles:\n  - name: keeper\n    permissions: [read, write]\n    resources: [\"memory/**\"]\nassignments:\n\
  \  - subject: \"agent:keeper\"\n    roles: [keeper]\n"

let graph_recall_returns_neighborhood_records_through_the_label_gate () =
  let space = Space.create "user:alice" "semantic" in
  let vault = Vault.create (Graph_store.create ()) in
  let write = mint Perm.write (rbac policy) ~subject:"agent:keeper" space in
  let read = mint Perm.read (rbac policy) ~subject:"agent:keeper" space in
  let d text ents label =
    draft text |> Record.with_label label |> Record.with_entities (List.map (fun (n, k) -> Record.entity n k) ents)
  in
  ignore (ok "acme" (Vault.remember vault space write (d "Alice works at ACME" [ ("ACME", "org") ] Label.Public)));
  let venice_id =
    ok "venice" (Vault.remember vault space write (d "ACME HQ address (confidential)" [ ("Venice", "place") ] Label.Sensitive))
  in
  Check.ok "link" ((Vault.store vault).link ~from:"ACME" ~rel:"based_in" ~to_:"Venice" venice_id);
  let hits, redacted = ok "public" (Vault.recall_neighborhood vault space read "ACME" 1 Label.Public (ctx ())) in
  Check.check "ACME hit" (List.exists (fun (h : Recall.recalled) -> Check.contains ~haystack:h.content.text ~needle:"Alice works at ACME") hits);
  Check.check "the Sensitive neighbor is not surfaced at Public" (redacted = []);
  let hits, redacted = ok "sensitive" (Vault.recall_neighborhood vault space read "ACME" 1 Label.Sensitive (ctx ())) in
  Check.check "no redactions" (redacted = []);
  Check.check "neighbor content" (List.exists (fun (h : Recall.recalled) -> Check.contains ~haystack:h.content.text ~needle:"confidential") hits)

let tests =
  [ ("graph_recall_returns_neighborhood_records_through_the_label_gate", graph_recall_returns_neighborhood_records_through_the_label_gate) ]
