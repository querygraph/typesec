# TypeSec, WorkOS and Arcade.dev

Reviewed on 2026-12-16 against [TypeSec 1.0.0 Spinoza](https://github.com/querygraph/typesec/releases/tag/v1.0.0)
and the vendors' published documentation.

> TypeSec turns identity, delegated consent and enterprise policy into typed
> authority governing what AI agents can execute, disclose and remember.

Consider an agent that can read a customer report and has permission to write
to Google Drive. Can it export the report to a personal account? Can it keep
a summary in memory after the original expires? Both questions require the
application to track what the data contains, where it came from and what the
agent intends to do with it.

That is TypeSec's strongest position. WorkOS establishes identity and
resource access. Arcade connects agents to tools and governs their execution.
TypeSec can carry restrictions through local computation, disclosure and
subsequent recall. **The first integration priority is to require every
mandatory approval before minting authority.** The provider tests below
show why this matters.

## 1. Competitive landscape

| Capability | TypeSec 1.0 | WorkOS | Arcade.dev |
|---|---|---|---|
| Enterprise identity, SSO and directory sync | Provider integrations | Managed identity and directory services | External identity providers |
| Agent identities and sessions | Typed agent lifecycle | Scoped agent identities and revocable sessions | Runtime user and agent context |
| Third-party credentials | Provider adapters | Pipes and Agent Vault | OAuth, API keys and user tokens |
| Resource-level authorization | RBAC, ODRL constraints and graph policies | Managed hierarchical FGA | Contextual Access hooks |
| MCP | Local gateway and proxy | MCP authentication | Managed gateways and tool execution |
| Tool arguments | Schemas and argument constraints | Application policy | Pre-execution hooks |
| Output disclosure | Sensitivity labels and guarded disclosure | Application policy | Post-execution filtering and redaction |
| Compile-time authority | Rust and OxCaml types | Runtime SDK checks | Runtime SDK and gateway checks |
| Governed agent memory | Typed recall, quarantine, purpose and retention | Application-defined | Custom integration |
| Decision evidence | Signed receipts for supported operations | Audit infrastructure | Tool execution records |
| Machine-checked policy laws | Lean, slean, LeanOx and Vermod | No comparable public offering identified | No comparable public offering identified |
| Hosted administration | Limited | Enterprise identity and authorization dashboard | Tool and gateway administration |

These are documented capabilities and integration options. The review used
local tests and simulated provider responses. It did not exercise live
WorkOS or Arcade tenants. The [earlier comparison](docs/typesec-and-auth-frameworks.md)
also covers decentralized identity.

## 2. WorkOS covers agent identity and delegated credentials

- [Agent Auth](https://workos.com/docs/agent-auth) gives agents scoped
  identities, short-lived access tokens and revocable sessions. WorkOS
  supports delegated agents and autonomous agents without a user principal.
- [Fine-Grained Authorization](https://workos.com/docs/fga/access-checks)
  evaluates direct resource grants, inherited roles and organization-wide
  permissions. A membership check can establish access to a particular project.
- [Pipes](https://workos.com/docs/pipes) manages third-party credentials and
  refreshes OAuth tokens. Relay can keep provider tokens out of agent environments.
- [Agent Vault](https://workos.com/docs/agent-vault) gives agents controlled
  access to signed-in browser sessions.

For a financial application, WorkOS can establish that an agent may access
a customer's records. TypeSec can require separate authority to read,
aggregate or disclose those records. A derived value can retain its source
sensitivity, and the vault can check the purpose of a later recall.

The [TypeSec WorkOS adapter](crates/typesec-integrations/src/workos.rs)
currently handles FGA checks. Agent Auth, Pipes and Agent Vault represent
additional integration opportunities.

## 3. Arcade overlaps most directly with TypeSec

Arcade combines [authorized tool calling](https://docs.arcade.dev/en/build/tool-calling/custom-apps/auth-tool-calling)
with an execution runtime. Its [Contextual Access](https://docs.arcade.dev/en/operate/governance/contextual-access)
hooks let customers supply their own policy logic at three points.

| Hook | What the policy can control |
|---|---|
| Access | Which tools a user can discover |
| Pre-execution | Whether a call proceeds and how its inputs change |
| Post-execution | Whether results reach the caller and which fields are redacted or transformed |

Arcade also supports [organization and project ordering, timeouts and failure modes](https://docs.arcade.dev/en/operate/governance/contextual-access/how-hooks-work),
[execution inspection](https://docs.arcade.dev/en/operate/governance/tool-executions)
and [multiple connected accounts](https://docs.arcade.dev/en/operate/governance/mcp-gateways/multi-profile).
These capabilities overlap with TypeSec's gateway, argument validation and
policy composition.

**An Arcade Contextual Access integration is the most direct way to put
TypeSec into an existing tool deployment.** A pre-execution hook could
evaluate the final destination and arguments. A post-execution hook could
apply disclosure rules to the result. Configure mandatory hooks to fail
closed. A post-execution hook cannot undo an external write.

## 4. Where TypeSec adds the most value

### Typed authority at the point of use

A Rust API can express the authority required to perform a write in its
signature. For example, an application might define the following function.

```rust,ignore
fn update_report(cap: &Capability<CanWrite, Report>, report: &Report) -> Result<(), Error>
```

Rust checks the permission and resource types. The application still needs
to check the specific resource, subject and capability lifetime. TypeSec's
[ProtectedTool::invoke](crates/typesec-agent/src/tool.rs#L79) checks subject,
resource identity, expiry and revocation before invoking the handler.
Every path to the sensitive operation must enforce the same boundary.

### Information flow through computations

```text
Public market data + Secret customer positions
                    ↓
          Secret investment analysis
                    ↓
        Explicit disclosure authority
```

The [sensitivity lattice and SecureValue](crates/typesec-core/src/secure_value.rs)
let local code preserve sensitivity through intermediate values. This
complements gateway filtering when an application combines results from
several tools before producing an output.

### Governed memory across sessions

The [Marciana memory vault](crates/typesec-memory/src/vault.rs) supports
typed recall ceilings, provenance, quarantine, purpose restrictions,
retention, guarded consolidation, forgetting and signed deletion receipts.
The distinction between a space scan and a content search is especially
important. A redacted hit in a search can reveal that a hidden record
matched the query. The [visibility rules](crates/typesec-memory/src/vault/visibility.rs)
suppress that hit before applying the result limit.

### Verified Modules

| Shared contract | Checked decisions | Host input combinations |
|---|---|---:|
| [Labels](proofs/vermod/Labels.lean) | Clearance ordering and label joins | 16 |
| [Visibility](proofs/vermod/Visibility.lean) | Record rejection precedence | 32 |
| [Visibility](proofs/vermod/Visibility.lean) | Reveal, redact or suppress | 4 |

The [Vermod verifier](scripts/verify_modules.py) checks both generated
backends on all 52 combinations. The [formal verification guide](docs/formal-verification.md)
distinguishes the proved laws from trusted inputs, code generation, host
adapters and storage. Provider consent and external execution remain
outside these two contracts.

## 5. Integration finding — fallback can skip a required approval

The [provider example](examples/provider_integrations.rs#L59) uses
`PriorityOrder`. This works when providers are alternatives. An application
that needs enterprise approval **and** user consent requires a different rule.

We tested the published Rust 1.0.0 crates with recording HTTP clients.
WorkOS ran first and returned `authorized: true` whenever consulted.
Arcade returned `status: pending` whenever consulted. The action was
`execute`, the subject was `om_123`, and the explicit Arcade mapping was
`gmail/list` to `Gmail.ListEmails`.

| Strategy | Resource | WorkOS called | Arcade called | Local verdict |
|---|---|---|---|---|
| PriorityOrder | `gmail/list` | Yes | No | **Allow** |
| PriorityOrder | `Gmail.ListEmails` | No | Yes | Deny |
| PriorityOrder | `gmail/unmapped` | Yes | No | **Allow** |
| AllowIfAll | `gmail/list` | Yes | Yes | Deny |
| AllowIfAll | `Gmail.ListEmails` | No | Yes | Deny |
| AllowIfAll | `gmail/unmapped` | Yes | No | **Allow** |
| DenyOverrides | `gmail/list` | Yes | Yes | Deny |
| DenyOverrides | `Gmail.ListEmails` | No | Yes | Deny |
| DenyOverrides | `gmail/unmapped` | Yes | No | **Allow** |

The [WorkOS parser](crates/typesec-integrations/src/workos.rs) recognizes
`type/id` and `type:id`. The [Arcade adapter](crates/typesec-integrations/src/arcade.rs)
recognizes explicit mappings and dotted tool names. Each can return
`Delegate` without making an HTTP request.

The [combinators](crates/typesec-core/src/combinator.rs#L194) behave as
documented. `PriorityOrder` stops at the first definitive answer.
`AllowIfAll` and `DenyOverrides` treat delegation as abstention. Changing
the resource spelling therefore changes which approvals are obtained.
These results concern local authorization. No Gmail operation was executed.

**Proposed rule.** Declare the required authorities for each operation
before evaluating it. Mint a capability only when every required authority
explicitly allows the same operation. Missing mappings, abstention, errors,
timeouts and pending consent must prevent minting. Keep fallback available
where a single authority is sufficient.

| Additional finding | Recommended change |
|---|---|
| JWT subjects, WorkOS memberships and Arcade user IDs can differ. The [JWT projection](crates/typesec-integrations/src/jwt/claims.rs#L65) can fall back to the subject. | Bind each provider ID to a verified tenant, user and agent. Require an actual membership ID for membership-scoped checks. |
| Arcade consent completion can yield a local allow. | Evaluate consent, permission to execute and authority to disclose data separately. |
| A user can connect multiple provider accounts. | Bind the selected account to the authorized operation and check it again at execution. |
| Pending authorization URLs appear in denial messages. | Return structured consent challenges separately from audit-safe denial reasons. |
| [Local capabilities](crates/typesec-core/src/capability.rs#L56) default to five minutes. | Cap validity at the earliest relevant upstream expiry and propagate revocation where available. |
| Provider tests use simulated responses. | Add opt-in live contract tests for both providers. |

## 6. Proposed architecture

```mermaid
flowchart TD
    W[WorkOS Agent Auth and AuthKit] --> T[TypeSec policy engine]
    F[WorkOS FGA] --> T
    A[Arcade MCP gateway] <-->|Authorization hooks| T
    V[Verified Modules] --> T
    T --> C[Typed capabilities]
    C --> E[Protected execution]
    C --> M[Governed memory]
    E --> R[Signed decision receipts]
    M --> R
```

The proposed Google Drive export would proceed in seven steps.

1. WorkOS authenticates the agent and the delegating user.
2. WorkOS FGA checks access to the customer resource.
3. Arcade resolves the selected Google account and obtains user consent.
4. TypeSec evaluates the destination, purpose, sensitivity and disclosure rules.
5. TypeSec mints narrowly scoped authority after all required approvals.
6. The protected handler executes the authorized operation through Arcade.
7. TypeSec records the decision and applies retention and recall policy to any stored result.

The diagram describes a proposed integration. Spinoza ships individual
provider adapters and local enforcement primitives. The complete workflow
still requires the orchestration and bindings below.

## 7. Recommended roadmap

| Priority | Deliverable | Outcome |
|---|---|---|
| P0 | Verified mandatory-approval combinator | No required authority can silently abstain |
| P0 | Provider-specific identity and tenant bindings | Each decision applies to the intended actor and account |
| P1 | Arcade Contextual Access webhook implementation | Apply policy to discovery, inputs and results |
| P1 | WorkOS Agent Auth, Pipes and FGA integration | Connect managed credentials and agent sessions to local capabilities |
| P1 | Typed input and output sensitivity contracts | Preserve restrictions across tool boundaries |
| P2 | Capability-bound execution receipts | Correlate authorization with the operation actually performed |
| P2 | Cross-language verified policy packages | Reuse checked decisions across Rust, OxCaml, Python and WASM |
| P3 | Hosted policy administration and decision exploration | Give operators a shared way to manage and inspect decisions |

## 8. Positioning and demonstration

WorkOS establishes the actor and enterprise grants. Arcade connects that
actor to external tools. TypeSec enforces what the application can do with
the resulting authority and information.

Demonstrate the distinction with two exports of the same customer report.
Keep the WorkOS identity, customer permission and Arcade authorization
constant. Allow the export to an approved corporate folder. Deny the export
to a personal account, then show that the agent cannot retain an unauthorized
summary in memory. Explain each outcome with the policy decision and its
receipt.

## Review evidence

The review ran four [Rust provider composition tests](crates/typesec-integrations/tests/provider_composition.rs),
15 [policy combinator tests](crates/typesec-core/src/combinator/tests.rs),
and 1,011 [OxCaml JWT and provider differential cases](oxcaml/integrations/test/diff_replay.ml)
with zero differences. The nine scenarios in section 5 were a separate
experiment against the published crates. The following commands rerun the
repository suites.

```sh
cargo test --locked -p typesec-integrations --test provider_composition
cargo test --locked -p typesec-core --lib combinator::tests
(cd oxcaml && opam exec --switch=5.4.0+ox -- dune test --force integrations/test)
```
