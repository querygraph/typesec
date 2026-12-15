(* The YAML policies of crates/typesec-agent/tests/common/mod.rs and the
   shared agent helpers. *)

open Typesec
open Typesec_agent
open Test_harness

let check_engine engine subject action resource = Policy.check engine ~subject ~action ~resource Policy.empty_context

let authed ?(subject = "agent:test") engine =
  get_ok "auth" (Secure_agent.authenticate_unverified (Secure_agent.create engine) (Typestate.credentials ~subject ~token:"tok"))

let rbac_analyst = {|
roles:
  - name: analyst
    permissions: [read]
    resources: ["reports/*"]
assignments:
  - subject: "agent:analyst"
    roles: [analyst]
|}

let rbac_writer_only = {|
roles:
  - name: writer
    permissions: [write]
    resources: ["data/*"]
assignments:
  - subject: "agent:writer"
    roles: [writer]
|}

let odrl_with_expiry expiry = Printf.sprintf {|
policies:
  - uid: "policy:timed-read"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:reader"
        action: read
        target: "reports/q1"
        constraints:
          - leftOperand: dateTime
            operator: lt
            rightOperand: "%s"
|} expiry

let odrl_purpose = {|
policies:
  - uid: "policy:purpose-read"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:analyst"
        action: read
        target: "reports/q1"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "analytics"
|}

let rbac_allow_read = {|
roles:
  - name: reader
    permissions: [read]
    resources: ["shared/*"]
assignments:
  - subject: "agent:combinator"
    roles: [reader]
|}

let odrl_prohibit_read = {|
policies:
  - uid: "policy:prohibit-read"
    type: Set
    rules:
      - type: prohibition
        assignee: "agent:combinator"
        action: read
        target: "shared/data"
|}

let odrl_permit_read = {|
policies:
  - uid: "policy:odrl-permit"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:odrl-only"
        action: read
        target: "private/data"
|}

let odrl_allow_shared_read = {|
policies:
  - uid: "policy:shared-permit"
    type: Set
    rules:
      - type: permission
        assigner: "org:acme"
        assignee: "agent:combinator"
        action: read
        target: "shared/data"
|}

let odrl_prohibit_training_read = {|
policies:
  - uid: "policy:training-prohibit"
    type: Set
    rules:
      - type: prohibition
        assignee: "agent:combinator"
        action: read
        target: "shared/data"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "training"
|}

let rbac_no_rules = {|
roles: []
assignments: []
|}
