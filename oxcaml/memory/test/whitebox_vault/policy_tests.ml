(* vault/tests.rs: use-time policy re-checks and purpose-bound recall. *)

open Typesec
open Fixture
module VT = Vault_types

let alice name = Space.create "user:alice" name

let configured_policy_engine_binds_purpose_at_use_time () =
  let engine =
    odrl
      {|
policies:
  - uid: "policy:mem"
    type: Set
    rules:
      - type: permission
        assignee: "agent:keeper"
        action: read
        target: "memory/user:alice/profile"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "support"
|}
  in
  let space = alice "profile" in
  (* seed through a permissive vault (the Rust test discards the result) *)
  let write = cap Perm.write "agent:keeper" space in
  ignore (Vault.remember (vault ()) space write (draft "ticket note" Record.Operator));
  let v = Vault.with_policy engine (vault ()) in
  let seed_write = cap Perm.write "agent:keeper" space in
  Check.check "write needs `write`, which ODRL doesn't grant"
    (is_policy_denied (Vault.remember v space seed_write (draft "x" Record.Operator)));
  let read = cap Perm.read "agent:keeper" space in
  Check.check "no purpose -> denied" (is_policy_denied (Vault.recall v space read VT.all ctx Label.sensitive));
  Check.check "support purpose satisfies the ODRL constraint"
    (Result.is_ok (Vault.recall v space read VT.all (with_purpose "support") Label.sensitive))

let every_alternate_read_path_binds_purpose_at_use_time () =
  let engine =
    odrl
      {|
policies:
  - uid: "policy:mem-alternate-reads"
    type: Set
    rules:
      - type: permission
        assignee: "agent:keeper"
        action: read
        target: "memory/user:alice/profile"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "support"
      - type: permission
        assignee: "agent:keeper"
        action: read_sensitive
        target: "memory/user:alice/profile"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "support"
|}
  in
  let space = alice "profile" in
  let v = Vault.with_policy engine (vault ()) in
  let read = cap Perm.read "agent:keeper" space and sensitive = cap Perm.read_sensitive "agent:keeper" space in
  Check.check "graph" (is_policy_denied (Vault.recall_neighborhood v space read "ACME" 1 Label.Internal ctx));
  Check.check "semantic" (is_policy_denied (Vault.recall_semantic v space read "ticket" 10 Label.Internal ctx));
  Check.check "reveal" (is_policy_denied (Vault.reveal v space sensitive (Space.next_id ()) ctx))

let purpose_binds_recall () =
  let space = alice "profile" and v = vault () in
  let write = cap Perm.write "agent:keeper" space and read = cap Perm.read "agent:keeper" space in
  ignore (ok "remember" (Vault.remember v space write (Record.for_purposes [ "support" ] (draft "support ticket detail" Record.Operator))));
  let analytics = ok "analytics" (Vault.recall v space read VT.all (with_purpose "analytics") Label.sensitive) in
  Check.check "support-only memory is invisible to analytics" (analytics.hits = []);
  let support = ok "support" (Vault.recall v space read VT.all (with_purpose "support") Label.sensitive) in
  Check.check "support sees it" (List.length support.hits = 1)

let tests =
  [ ("configured_policy_engine_binds_purpose_at_use_time", configured_policy_engine_binds_purpose_at_use_time);
    ("every_alternate_read_path_binds_purpose_at_use_time", every_alternate_read_path_binds_purpose_at_use_time);
    ("purpose_binds_recall", purpose_binds_recall) ]
