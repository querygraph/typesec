---
lang: en-US
---

# Preface

This book describes Typesec, a system for carrying authorization evidence in
types while leaving policy decisions explicit at runtime. It is both a design
record and a codebase guide.
The intent is not just to say what the repository contains, but to explain why
each piece exists, how the pieces fit together, and what security property the
system is trying to make harder to accidentally lose.

One direct inspiration was David Andrzejewski's Scale By the Bay 2018 talk,
["Privacy aware data science in Scala with monads and type level programming"](https://www.youtube.com/watch?v=hoVIqh1qjXM).
That talk connected notebook-era data science, information-flow control, and
type-level programming. It also pointed back to the Haskell
[SecLib](https://hackage.haskell.org/package/seclib-0.7) model of wrapping
data in a security-labeled container. Typesec takes that lineage in a Rust
direction: runtime policy still decides, but the proof and the protected data
shape are carried by types. A cleaned transcript of David's talk is included at
`docs/david-andrzejewski-scale-by-the-bay-2018-transcript.md`.

The project began from a simple observation: agentic software makes ordinary
authorization mistakes more dangerous. A human-facing web request usually has a
short life. An AI agent can be long-running, can call many tools, can make many
intermediate decisions, and can wander through code paths that were not
anticipated when the first permission guard was written. If security depends on
remembering to call `check_permission()` before every dangerous action, the
system is only as strong as its most forgetful call site.

Typesec moves the central permission proof into Rust's type system. Runtime
policy still matters. RBAC and ODRL policies are parsed and evaluated at
runtime. But once a policy engine allows an action, the result is not just a
boolean. The result is an unforgeable typed value:

```rust
Capability<CanWrite, Report>
```

That value becomes the proof required by sensitive APIs. Code that writes a
report should accept a write capability. Code that reads sensitive data should
accept a sensitive-read capability. Code that exfiltrates data should be forced
to say so in its type signature. The ideal is a codebase where the compiler can
show us the security boundary before the program ever runs.

The newer `SecureValue<L, T, R>` layer extends that idea from operations to data
itself. A sensitive string can be transformed while it remains opaque. It can be
combined with other values while the type-level label tracks the more
restrictive result. It cannot be unwrapped or declassified unless the caller has
the corresponding capability.

The repository now lives at:

```text
git@github.com:querygraph/typesec.git
```

The local branch `main` tracks `origin/main`. Before publishing, the workspace
was checked with:

```sh
cargo check --workspace
```

The Grust integration was also checked with:

```sh
cargo check -p typesec-cli --example company_graph_grust_sail
```

# The Problem

Most authorization code is guard-based. A function starts with a condition:

```rust
if acl.check(user, "write", resource) {
    resource.write(data);
}
```

This pattern is familiar, easy to understand, and often good enough for small
systems. It also has a structural weakness: the guard is separate from the
operation. Every call path has to remember the guard. Every refactor has to
preserve the guard. Every new integration has to know which guard applies.

Agentic systems stress this weakness. An agent may plan, retrieve data, call a
tool, revise the plan, call another tool, ask another model, and then publish a
result. Each of those steps can cross a policy boundary. Some boundaries are
ordinary application boundaries, such as read versus write. Others are
AI-specific boundaries, such as train, infer, or exfiltrate.

The central design question for Typesec is:

> Can we make the permission proof part of the API shape, so the dangerous
> action is not callable unless the proof is already in scope?

Typesec does not remove runtime policy evaluation. It changes what runtime
policy evaluation returns. A policy check that allows an action mints a
capability. The capability is then consumed or borrowed by APIs that require
that access.

The most important consequence is that permission becomes visible in function
signatures:

```rust
fn write_report(cap: &Capability<CanWrite, Report>, report: &Report) {
    // The body can assume the policy engine approved this subject
    // for this permission and this resource.
}
```

There is no matching function that takes only `&Report` and quietly writes it.
If such a function appears, it is visible during review as a policy bypass.

# The Security Model

Typesec is built around a small set of invariants.

First, capabilities are unforgeable outside `typesec-core`. The
`Capability<P, R>` fields are private, and the constructor that skips policy
evaluation is `pub(crate)`. External crates cannot write:

```rust
Capability { ... }
```

and they cannot call the unchecked constructor. They must ask a policy engine.

Second, permission types are sealed. The `Permission` trait is implemented by
Typesec's own marker types, such as `CanRead`, `CanWrite`, `CanDelete`,
`CanReadInternal`, `CanReadSensitive`, `CanReadSecret`, `AiCanInfer`, `AiCanTrain`, and
`AiCanExfiltrate`.
External crates cannot invent `CanDoAnything` and use it as a back door.

Third, resource types implement a `Resource` trait. A resource exposes a stable
identifier, and that identifier is what runtime policy engines evaluate. The
type parameter still matters. `Capability<CanWrite, Report>` is not the same
type as `Capability<CanWrite, CustomerRecord>`, even if both are represented at
runtime by strings.

Fourth, agent authentication is represented as typestate. The core agent starts
as:

```rust
Agent<Unauthenticated>
```

After successful authentication it becomes:

```rust
Agent<Authenticated>
```

Only the authenticated state exposes capability-requesting behavior. This makes
"forgot to authenticate" a type error instead of a late runtime surprise.

Fifth, every policy decision is auditable. The runtime bridge emits structured
events through `tracing`, so production users can connect the policy layer to
their logging or SIEM infrastructure.

These invariants are intentionally modest. Typesec is not pretending that the
type system can know every business rule at compile time. The type system
enforces that sensitive operations require a proof. Runtime policy decides
whether the proof should be minted.

# Architecture at a Glance

Before the prose tour, five pictures of the load-bearing pieces. The Mermaid
sources are inline below (the book build renders them; GitHub renders them too).

The single most important diagram is the capability-minting flow. A `Capability`
is unforgeable proof, and the only production path to one runs a `PolicyEngine`
and emits an audit event; a denial is a typed error, never a capability.

```mermaid
flowchart LR
    R["Request:<br/>subject + action + resource"] --> E{"PolicyEngine<br/>check_with_context"}
    E -->|Allow| M["mint_capability*"]
    E -->|"Deny(reason)"| D["Err: CapabilityError::Denied"]
    E -->|Delegate| FB{"fallback engine?"}
    FB -->|yes| E
    FB -->|no| U["Err: UnhandledDelegation"]
    M --> A[("AuditEvent<br/>(always emitted)")]
    M --> C["Capability P,R<br/>unforgeable proof"]
    C --> G["guarded fn that<br/>demands Capability P,R"]
    classDef ok fill:#e6ffed,stroke:#2da44e;
    classDef bad fill:#ffebe9,stroke:#cf222e;
    class M,C,G ok;
    class D,U bad;
```

The workspace is eleven crates layered on `typesec-core`. The umbrella
`typesec` crate re-exports the core, policy, agent, macro, and integration
surfaces behind feature flags; `typesec-memory` and `typesec-wasm` remain
purpose-built distribution surfaces rather than being hidden inside the
facade.

```mermaid
flowchart TD
    core["typesec-core<br/>Capability · PolicyEngine · SecureValue · typestate · glob"]
    macro["typesec-macro"] --> core
    rbac["typesec-rbac<br/>RBAC + Graph engines"] --> core
    odrl["typesec-odrl<br/>ODRL engine + audit"] --> core
    integ["typesec-integrations<br/>JWT · WorkOS · Arcade · DID"] --> core
    agent["typesec-agent<br/>SecureAgent · ProtectedTool"] --> core
    agent --> rbac
    agent --> odrl
    memory["typesec-memory<br/>Marciana vault · labels · stores · cognition"] --> core
    memory --> agent
    memory --> integ
    py["typesec-python"] --> core
    py --> memory
    wasm["typesec-wasm<br/>JS/TS guards · WasmMemoryVault"] --> core
    wasm --> agent
    wasm --> memory
    cli["typesec-cli"] --> agent
    cli --> integ
    cli --> memory
    facade["typesec (facade)"] --> agent
    facade --> integ
    facade --> macro
```

Every engine — RBAC, the graph engine, ODRL, and the provider-backed engines —
implements the same `check_with_context` contract returning `Allow`, `Deny`, or
`Delegate`, so they compose under `ComposedEngine` and `FallbackEngine`.

```mermaid
flowchart TD
    I["PolicyEngine check_with_context<br/>→ Allow | Deny(reason) | Delegate(reason)"]
    rbac["RbacEngine<br/>roles + inheritance + glob"] --> I
    gpe["GraphPolicyEngine<br/>typed graph + deny-overrides"] --> I
    odrl["OdrlEngine<br/>permission/prohibition/duty + constraints"] --> I
    prov["Provider engines<br/>JWT · WorkOS · Arcade"] --> I
    composed["ComposedEngine / FallbackEngine<br/>combine the above"] --> I
```

`SecureAgent<S>` is a typestate machine: the capability-requesting and `execute`
methods exist only on the `Authenticated` state, so calling them on an
unauthenticated agent is a compile error, not a runtime check.

```mermaid
stateDiagram-v2
    [*] --> Unauthenticated
    Unauthenticated --> Authenticated: authenticate_with
    Authenticated --> Authenticated: request_capability
    Authenticated --> Authenticated: execute
    note right of Unauthenticated
      request_capability and execute do not
      exist on this state — calling them is
      a compile error
    end note
```

When agents collaborate, a prompt is sealed into a DID envelope whose ciphertext
is AEAD-bound to its routing and timing identity; the gateway verifies signature,
replay, and expiry, then reveals the plaintext only under a typed capability and
returns an audit-safe attestation that records who did what to which resource
without exposing the payload.

```mermaid
sequenceDiagram
    participant A as Agent A (sender)
    participant G as TypeDID Gateway (recipient)
    participant P as PolicyEngine
    A->>A: seal(prompt) → DID envelope<br/>(Ed25519 sign + ChaCha20-Poly1305, AAD-bound)
    A->>G: envelope
    G->>G: verify signature · reject replay · check expiry
    G->>P: mint_capability(subject, action, resource)
    P-->>G: Allow → Capability
    G->>G: reveal payload under the capability
    G-->>A: audit-safe attestation<br/>(subject, action, resource, privacy — no payload)
```

# Workspace Tour

The repository is a Rust workspace with eleven crates:

```text
typesec           facade crate re-exporting the common API
typesec-core      traits, phantom types, Capability, SecureValue, PolicyEngine, typestate
typesec-rbac      YAML RBAC parser, validator, engine, and code generator
typesec-odrl      YAML ODRL subset, constraints, prohibitions, and audit events
typesec-agent     SecureAgent wrapper for async capability requests and execute
typesec-integrations JWT/OIDC, WorkOS FGA, and Arcade-style tool auth engines
typesec-macro     derive and policy macros for typed role declarations
typesec-cli       validate, check, generate, and run commands
typesec-memory    Marciana vault, labels, stores, guarded memory tools, and cognition traits
typesec-python    PyO3 bindings for Rust-backed Python policy gates
typesec-wasm      JavaScript/TypeScript tool guards and the in-memory WASM vault
```

The integration layer also includes an initial DID messaging boundary. DIDs are
used as verifiable subjects and key-discovery handles, while policy still flows
through `PolicyEngine`. A DID-wrapped prompt can be verified, decrypted into a
`SecureValue<Sensitive, String, GenericResource>`, and sent to Ollama only after
Typesec mints both the sensitive-read and AI-inference capabilities. The local
implementation uses `Ed25519DidKeyStore` for Ed25519 signatures, X25519 key
agreement, and ChaCha20-Poly1305 payload encryption. A deterministic
non-cryptographic demo store remains available only for tests or behind the
`demo-crypto` feature; production backends can also plug in DIDComm/JWE,
Hyperledger Indy VDR, or a Universal Resolver adapter behind the same resolver
trait.

The repository also includes:

```text
examples/rbac_agent.rs
examples/odrl_agent.rs
examples/provider_integrations.rs
examples/did_messaging.rs
examples/typedid_agent_communications.rs
examples/memory_agent.rs
examples/memory_consolidation.rs
examples/pydantic_ai_capabilities.py
examples/typedid_framework_adapters.py
examples/company_graph/company_graph_grust_sail.rs
examples/company_graph/graph_policy_schema.rs
examples/company_graph/langchain_company_graph.py
examples/company_graph/pydantic_company_graph.py
policies/rbac-example.yaml
policies/odrl-example.yaml
docs/did-messaging.md
docs/typedid-agent-communications.md
docs/typedid-ecosystem.md
docs/company-graph-grust-sail.md
docs/oauth-provider-integrations.md
docs/typesec-and-auth-frameworks.md
tests/python/test_cli_policy.py
tests/python/test_pydantic_ai_capabilities.py
tests/python/test_typedid_framework_adapters.py
```

The root workspace uses Rust 2024. Common dependencies are declared in
`[workspace.dependencies]`: `tokio`/`futures` (async), `serde`/`serde_json` and
`serde_yaml` (the last is the maintained `serde_norway` fork, renamed via Cargo's
`package =` so existing `serde_yaml::` paths keep working), `garde` (validation),
`clap`, `chrono`, `tracing`/`tracing-subscriber`, `thiserror`/`anyhow`, `zeroize`,
`syn`/`quote`/`proc-macro2`, `glob`, `jsonwebtoken`, `reqwest`, the PyO3 binding
(`pyo3`), and the DID envelope cryptography crates (`ed25519-dalek`,
`x25519-dalek`, `chacha20poly1305`, `sha2`, `getrandom`).

Grust is published on crates.io (`grust-graph`, `grust-cypher`, and `grust-sail`
are at `0.24.1`). Cannaregio pins the registry releases only, so a
Typesec checkout builds identically with or without a sibling `../grust`
working copy, and a Grust checkout in mid-development can never leak into a
Typesec build:

```toml
# workspace Cargo.toml
grust-graph  = { version = "0.24.1", features = ["typed-zod-rs"] }
grust-cypher = { version = "0.24.1" }
grust-sail   = { version = "0.24.1" }
```

To develop Typesec and Grust together, add a temporary `[patch.crates-io]`
entry pointing at the sibling `../grust` checkout; do not commit it.

Typesec intentionally does not maintain a second Sail source revision. It
compiles against the released Grust adapter contract; the composing QueryGraph
or Marciana release owns the exact Sail executable pin and live compatibility
gate. This keeps authorization semantics independent of a moving execution
engine while still exercising the company-graph integration through
`grust-sail`.

The package is named `grust-graph`, while its library is imported as `grust`.
The facade re-exports the core graph API, while `grust-sail` exposes the Sail
adapter types directly. The `typed-zod-rs` feature lets Typesec route policy YAML
and JSON through Zod schemas before typed Rust structs lower into a Grust graph.
The same graph schema is then passed to Grust backends with `put_typed_graph`,
and `grust-cypher` lets Typesec apply Cypher DDL constraints or execute an
authorized Cypher mutation through the same graph store boundary.

# `typesec-core`

The core crate is where the security idea becomes concrete. It contains the
unforgeable capability type, permission markers, resource abstraction, policy
engine trait, typestate agent, policy combinators, and security-labeled values.

## Capabilities

The central type is:

```rust
pub struct Capability<P: Permission, R: Resource> {
    id: CapabilityId,
    subject: SubjectId,
    resource_id: ResourceId,
    issued_at: SystemTime,
    expires_at: SystemTime,
    revocation: Option<(RevocationEpoch, u64)>,
    revocation_list: Option<Arc<CapabilityRevocationList>>,
    _permission: PhantomData<fn() -> P>,
    _resource: PhantomData<fn() -> R>,
}
```

At runtime, the value stores a unique capability id, the subject, the resource
identifier, and the lease: when the capability was minted, when it expires, and
optional revocation bindings. The permission and resource types are represented
with `PhantomData`. They cost nothing at runtime, but they force the compiler to
distinguish a read capability from a write capability.

A capability is a cached policy decision, not a permanent credential. Every
consuming API calls `ensure_active()`, which rejects a capability that has
outlived its lease, whose `RevocationEpoch` has been bumped since mint, or whose
id appears in a `CapabilityRevocationList`. The default lease is five minutes;
`MintOptions` lets callers shorten it per risk — a declassification capability
warrants seconds, a low-risk read can hold the default.

The constructor is deliberately hidden:

```rust
pub(crate) fn new_minted(
    subject: impl Into<SubjectId>,
    resource_id: impl Into<ResourceId>,
    issued_at: SystemTime,
    ttl: Duration,
    revocation: Option<RevocationEpoch>,
    revocation_list: Option<Arc<CapabilityRevocationList>>,
) -> Self
```

That one visibility choice carries much of the design. The capability can be
minted by code inside `typesec-core`, but not by consumers. Consumers call
`mint_capability`, which first asks a `PolicyEngine`.

Capabilities are intentionally not `Clone`. A privilege should not spread
through the program by accident. If code needs to share a capability, it passes
a reference. This is a small choice, but it aligns the ergonomics with the
security model: possession of a capability is meaningful.

## Permissions

Permissions are marker types. The names are runtime strings when a policy
engine needs to evaluate a request, but static types when APIs require proof.
The project includes ordinary permissions:

```text
read
write
delete
execute
delegate
read_sensitive
write_sensitive
declassify
```

It also includes AI-oriented permissions:

```text
ai:infer
ai:train
ai:exfiltrate
```

The exfiltration permission is especially important. If an agent can send data
outside a trust boundary, that path should not be hidden inside an ordinary
"write" operation. A function that requires
`Capability<AiCanExfiltrate, CustomerData>` announces the risk in its signature.

The declassification permission is similarly explicit. If code lowers a
protected value from `Sensitive` or `Secret` to `Public`, it should not look like
an ordinary read. A function that accepts `Capability<CanDeclassify, Report>`
is telling reviewers that this path intentionally releases a derived value.

## Secure Values

SecLib's useful lesson for Typesec is that the protected value itself should
have a shape the compiler can recognize. Typesec now has:

```rust
pub struct SecureValue<L: PrivacyLevel, T, R: Resource> {
    value: T,
    resource_id: String,
    _label: PhantomData<fn() -> L>,
    _resource: PhantomData<fn() -> R>,
}
```

The fields are private. Consumers cannot extract `value` by pattern matching.
They can transform it:

```rust
let email: SecureValue<Sensitive, String, CustomerRecord> =
    SecureValue::protect(customer.email, &customer);

let domain = email.map(|addr| addr.split('@').last().unwrap_or("").to_owned());
```

The label is preserved through `map`. When two protected values are combined
with `zip`, the `Join` trait computes the more restrictive privacy label:

```text
Public + Sensitive -> Sensitive
Sensitive + Secret -> Secret
Internal + Public -> Internal
```

This is deliberately small. It is not a complete information-flow-control
language, and it does not model every SecLib operation. But it gives application
code a first-class way to keep sensitive data opaque while still doing useful
work with it.

Extraction is limited to explicit release paths. `SecureValue<Public, T, R>` can
be unwrapped with `into_public`. `reveal` takes a capability whose permission
reveals the label (the sealed `Reveals<L>` relation): `CanReadInternal` or higher
for `Internal`, `CanReadSensitive` or higher for `Sensitive`, and only
`CanReadSecret` for `Secret`. Nothing implies `CanReadSecret`, so no existing
grant reaches secrets; policies must name `read_secret`. Revealing a secret with
`CanReadSensitive` is a compile error. To lower the label, code must hold:

```rust
Capability<CanDeclassify, R>
```

and, for a `Secret`, also `Capability<CanReadSecret, R>` (`declassify_secret`
takes both). That makes declassification visible at the call site and in the
policy log.

## Resources

Resources implement:

```rust
pub trait Resource {
    fn resource_id(&self) -> &str;
    fn resource_type() -> &'static str;
}
```

The policy engine sees the identifier. Rust sees the type. This lets Typesec
bridge dynamic policy files with typed application code.

For quick CLI and test paths, the core crate also provides generic resources.
Examples define domain-specific resources, such as employee nodes,
relationships, company graphs, and employee networks.

## Policy Results

All policy engines return:

```rust
pub enum PolicyResult {
    Allow,
    Deny(String),
    Delegate(DelegationReason),
}

pub struct DelegationReason {
    pub engine: &'static str,
    pub reason: String,
    pub context: Option<String>,
}
```

`Allow` mints a capability. `Deny` returns an error with a reason. `Delegate`
means this engine has no definitive answer and another engine may decide. The
delegation reason records which engine abstained, why it abstained, and
optionally the surrounding delegation context. ODRL uses delegation naturally:
if an ODRL policy has no matching rule, it can defer to RBAC.

The error type for capability acquisition is:

```rust
pub enum CapabilityError {
    Denied { reason: String },
    UnhandledDelegation,
    EngineError(Box<dyn std::error::Error + Send + Sync>),
}
```

If a single engine delegates and no wrapper handles that delegation, minting
fails with `UnhandledDelegation`. The composition layer solves this for
deployed combinations, and the structured delegation reason keeps enough
provenance for CLI, Python, and audit output to report where the abstention
came from.

## Minting

The minting flow is the core runtime bridge:

```text
agent.request_capability::<CanWrite, Report>(&report)
  -> engine.check(subject, "write", report.resource_id())
  -> PolicyResult::Allow
  -> Capability::new_minted(subject, resource_id, now, ttl, revocation, revocation_list)
```

The function that performs this is `mint_capability`. It emits an audit event
for every decision and only calls the hidden constructor after an allow.

Two variants give callers control over the lease. `mint_capability_with` takes
`MintOptions`, which carries the TTL, an optional `RevocationEpoch`, and an
optional `CapabilityRevocationList`:

```rust
let epoch = RevocationEpoch::new();
let options = MintOptions {
    ttl: Duration::from_secs(30),
    revocation: Some(epoch.clone()),
    ..MintOptions::default()
};
let cap: Capability<CanDeclassify, CustomerRecord> =
    mint_capability_with(&engine, subject, &customer, &options)?;

// Later — policy reload, incident response, governance change:
epoch.revoke_all();
cap.ensure_active(); // Err(CapabilityUseError::Revoked { .. })
```

A `RevocationEpoch` is a cheap, cloneable shared counter. Capabilities record
its value at mint; bumping it invalidates every capability minted before the
bump, immediately, without waiting out the TTL. This closes the gap between
"the policy changed" and "the proof stops working".

For narrower incident response, bind capabilities to a
`CapabilityRevocationList` and revoke the id of exactly the compromised proof:

```rust
let crl = Arc::new(CapabilityRevocationList::new());
let options = MintOptions::default().with_revocation_list(crl.clone());
let cap: Capability<CanRead, CustomerRecord> =
    mint_capability_with(&engine, subject, &customer, &options)?;

crl.revoke(cap.id());
cap.ensure_active(); // Err(CapabilityUseError::RevokedById { .. })
```

`mint_capability_for_id` accepts the resource id as a plain string for callers
that already have a stable identifier. Async variants
(`mint_capability_async`, `mint_capability_with_async`, and
`mint_capability_for_id_async`) call the async policy surface and then record
through the async audit sink path. The minted capability is bound to that id
exactly as in the `&R` form; every consumption site still compares ids at use
time.

## Typestate

The typestate module defines:

```rust
Agent<Unauthenticated>
Agent<Authenticated>
```

The state marker trait is sealed. External crates cannot add fake states. The
production transition from unauthenticated to authenticated is
`authenticate_with`, which consumes the unauthenticated agent, passes the
credentials to an `Authenticator`, and binds the agent to the *verified*
subject the authenticator returns — never the claimed one. `JwtAuthenticator`
in `typesec-integrations` is the reference implementation; it verifies the
token against a JWKS endpoint and rejects credentials whose claimed subject
does not match the token's `sub` claim.

For tests, demos, and deployments where identity is established out of band,
`authenticate_unverified` trusts the claimed subject as-is and logs a warning.
The honest name is the point: the dangerous path announces itself at every
call site.

Credentials carry their bearer secret in a `Token` newtype. `Token` redacts
its contents from `Debug` output and implements neither `Display` nor
`PartialEq` — printing a credentials struct cannot leak the secret into logs,
and equality against a guessed string cannot become a brute-force oracle. The
raw secret is read through a single explicit `expose()` call at the verifier
boundary.

The point of this crate is not to own identity. The point is to make the
authenticated state visible in the type system after identity has been
established.

## Combinators

The combinator module lets multiple policy engines be combined. It supports four
strategies:

```text
PriorityOrder   first non-delegating answer wins
AllowIfAll      all definitive engines must allow
AllowIfAny      any allow is enough unless all deny or delegate
DenyOverrides   any deny beats any allow
```

`DenyOverrides` is the conservative XACML-style choice. `PriorityOrder` is
useful when a more specific policy should get the first chance to decide and
fall back to a broader one only on delegation.

# OAuth, Arcade, WorkOS, and Typesec

Typesec is not an OAuth replacement. That point matters because the modern
agent-security stack already has strong identity and delegation systems. OAuth,
OIDC, AuthKit, WorkOS, Arcade, and provider-specific consent flows all solve
real problems that Typesec should not try to reimplement.

The better architecture is layered:

```text
OAuth/OIDC proves identity and delegates external authority
WorkOS models enterprise users, organizations, sessions, RBAC, and FGA
Arcade manages agent-facing OAuth/tool authorization for SaaS tools
Typesec converts allowed decisions into typed local capabilities
```

This comparison is also recorded in
`docs/typesec-and-auth-frameworks.md`. The short version is:

> OAuth proves and delegates identity. Typesec turns authorization decisions
> into compile-time-visible authority inside agent/tool code.

## The Comparison

The systems operate at different layers:

```text
Typesec   code-level enforcement for agent/tool execution
Arcade    MCP/tool runtime and delegated user auth for external services
WorkOS    identity, OAuth apps, RBAC/FGA, enterprise auth infrastructure
```

Typesec's core primitive is `Capability<P, R>` plus typestate
`Agent<Authenticated>`. Arcade's core runtime primitive is a user-specific tool
authorization and managed OAuth/API-key token state. WorkOS's primitives are
OAuth/OIDC tokens, organization claims, roles, permissions, and FGA access
checks.

That gives each system a natural strength:

```text
Use WorkOS when you need enterprise login, SSO, organizations, RBAC, IdP sync,
and resource-scoped FGA for application objects.

Use Arcade when an agent needs to act as a user inside external SaaS systems
such as Gmail, Slack, GitHub, Jira, or Google Drive.

Use Typesec when local tool code must not run unless the program holds a typed
proof that authorization already happened.
```

Arcade and WorkOS still return runtime facts. A token verifies. A consent flow
completes. An authorization API returns `authorized: true`. Those facts are
important, but ordinary application code can still ignore them unless every
call site is disciplined. Typesec adds the local last mile: the handler is
written to require a typed capability, so the call cannot be made by accident.

## Where DIDs Fit

DIDs add another edge identity and messaging pattern. They are useful when an
agent, user, service, model gateway, or organization needs a portable
cryptographic identifier that can be resolved without depending on one OAuth
provider. A DID document can advertise verification methods and service
endpoints. A message can be signed by the sender DID and encrypted for the
recipient DID.

That does not replace Typesec policy. DID verification answers:

```text
Did the sender control did:key:z... when it signed this envelope?
Was the ciphertext encrypted for this local recipient DID?
Which keys and endpoints are advertised by the DID document?
```

Typesec answers a different question:

```text
May did:key:z... run ai:infer on prompt/session/123?
May this code reveal a Secret prompt?
May the result be sent outside the current trust boundary?
```

The DID support therefore belongs in `typesec-integrations`, not
`typesec-core`. The integration crate verifies and decrypts the message at the
edge, then hands the result to the same `PolicyEngine` and `SecureValue`
machinery as every other integration.

The current implementation is deliberately modest:

```text
Did                 parsed decentralized identifier string
DidDocument         verification methods, key agreement, service endpoints
DidResolver         trait for resolving a DID to a DID document
DidKeyStore         trait for signing, verifying, encrypting, and decrypting
DidEnvelope         encrypted DID-wrapped prompt envelope
DidMessageGateway  verifier/decrypter that returns a protected prompt
DidOllamaClient    Ollama bridge for verified or still-wrapped prompts
```

`StaticDidResolver` keeps local resolution deterministic, and
`Ed25519DidKeyStore` provides the default local cryptographic key store. The
optional `DemoDidKeyStore` is non-cryptographic and available only for tests or
with the `demo-crypto` feature. Production deployments can implement the same
traits with DIDComm/JWE, HPKE, HSM/KMS-backed keys, Hyperledger Indy VDR,
`did:web`, `did:key`, or a Universal Resolver client.

The Ed25519 store is rotation-aware. `rotate_key(did, key)` adds a new active
version, `active_key_version(did)` reports what new envelopes will use, and
`document(did)` advertises non-retired verification methods as `active` or
`previous`. Previous keys keep in-flight envelopes valid until
`retire_key(did, version)` removes them from new documents and makes that
verification method fail.

## DID-Wrapped Prompts and Ollama

The first concrete DID use case is an encrypted prompt for a local or modified
Ollama server. The conservative path keeps Typesec in charge of reveal:

```text
DID envelope arrives
  -> require authVersion = typesec.did-envelope-auth.v2
  -> DidResolver resolves sender and recipient DID documents
  -> DidKeyStore verifies the complete length-framed envelope transcript
  -> DidKeyStore decrypts for the local recipient DID
  -> DidMessageGateway returns VerifiedDidPrompt
  -> prompt is SecureValue<Sensitive, String, GenericResource>
  -> PolicyEngine mints AiCanInfer and CanReadSensitive capabilities
  -> DidOllamaClient sends plaintext to Ollama
```

The important detail is the `SecureValue` boundary. The decrypted prompt is not
returned as an ordinary string. It becomes:

```rust
SecureValue<Sensitive, String, GenericResource>
```

That means the client must hold a sensitive-read capability to reveal it:

```rust
let verified = gateway.open_prompt(&envelope)?;

let infer: Capability<AiCanInfer, _> =
    mint_capability(engine, verified.subject().as_str(), verified.resource())?;
let read: Capability<CanReadSensitive, _> =
    mint_capability(engine, verified.subject().as_str(), verified.resource())?;

let ollama = DidOllamaClient::new("http://localhost:11434", "llama3.2");
let response = ollama.chat_verified_prompt(verified, &infer, &read)?;
```

The gateway rejects missing, legacy, and unknown authentication versions.
Version 2 length-frames and authenticates routing, timing, policy claims,
conversation and reply metadata, key id, nonce, and ciphertext. Its verified
prompt and TypeDID message types have private fields, so downstream code can
read authenticated values through accessors but cannot forge gateway
provenance. After signature verification, the DID-message gateway accepts only
prompt and reply types and the TypeDID gateway accepts only TypeDID messages;
cross-protocol envelopes are rejected before decryption or replay consumption.
`VerifiedTypeDidContext::claims()` borrows the complete signed claim map without
allocating, so downstream boundaries can enforce count and byte budgets and
allowlist trusted names before choosing whether to construct a cloned audit
attestation. The existing `claim(name)` accessor remains the narrow path for a
single value. Both expose authenticated assertions, not automatic
authorization; application-defined claims still require the appropriate trust
source and policy validation.

When the Ollama reply needs to travel with the same authority context as the
prompt, Typesec can bind the assistant message back to the prompt:

```rust
let reply = ollama.chat_verified_prompt_bound(
    verified,
    gateway_did,
    &resolver,
    &key_store,
    &infer,
    &read,
)?;
```

This returns a new signed and encrypted DID reply envelope. The reply envelope
uses a fresh DID-shaped id, keeps the prompt's action, resource, and privacy
metadata, and stores a `reply_to` reference containing the prompt envelope id and
digest. That reference is included in the reply signature, so the reply cannot
be detached from the prompt or rebound to a different prompt without invalidating
the envelope.

There is also a compatibility path for a DID-aware Ollama fork:

```rust
let response = ollama.chat_wrapped_prompt(&envelope)?;
```

That sends the whole envelope under a `did_envelope` JSON field. This is useful
when the model gateway expects the DID-wrapped prompt directly. The stricter
local path should remain the default for Typesec-controlled applications
because the plaintext reveal is guarded by typed capabilities.

## DID Examples

The repository includes a runnable DID example:

```sh
cargo run -p typesec-cli --example did_messaging
```

It creates two local `did:key` identifiers:

```rust
let alice_key = Ed25519DidKey::from_seed(b"alice");
let gateway_key = Ed25519DidKey::from_seed(b"typesec-ollama-gateway");

let alice = Did::key(alice_key.signing_public());
let gateway_did = Did::key(gateway_key.signing_public());
```

Then it registers DID documents in a `StaticDidResolver`, creates a
`DidEnvelope`, verifies and decrypts that envelope through `DidMessageGateway`,
and sends the prompt through `DidOllamaClient` only after policy mints
`Capability<AiCanInfer, _>` and `Capability<CanReadSensitive, _>`.

That example is intentionally offline. It uses `Ed25519DidKeyStore`,
`StaticDidResolver`, and `RecordingHttpClient`, so it exercises the Typesec
boundary without requiring a live Ollama server, a public DID registry, or a
Hyperledger ledger.

The same trait shape supports more realistic DID methods:

```text
did:key       derive the document from key material; best for local tests
did:web       fetch a DID document from an HTTPS domain
did:indy      read DID state from Hyperledger Indy through Indy VDR
public DID    call a Universal Resolver and translate the DID document
```

For Hyperledger development, a local setup has three pieces:

```text
VON Network      local development Indy Node network and ledger browser
Indy VDR proxy   Rust-side ledger reader and DID resolver endpoint
Typesec adapter  DidResolver implementation that maps VDR JSON to DidDocument
```

The local ledger can be started outside this repo:

```sh
git clone https://github.com/bcgov/von-network.git
cd von-network
./manage build
REGISTER_NEW_DIDS=True ./manage start
curl -fsS http://localhost:9000/genesis -o /tmp/von-genesis.txn
```

VON's browser is normally available at `http://localhost:9000`. Its README
describes it as development-only infrastructure and exposes a `/genesis`
endpoint for clients. With `REGISTER_NEW_DIDS=True`, the browser can also
enable the local "Authenticate a New DID" flow for writing sandbox DIDs through
a known trust anchor.

Indy VDR can then read the local ledger:

```sh
git clone https://github.com/hyperledger-indy/indy-vdr.git
cd indy-vdr
cargo build --bin indy-vdr-proxy
./target/debug/indy-vdr-proxy -p 9001 -g /tmp/von-genesis.txn
```

Smoke tests:

```sh
curl -fsS http://localhost:9001/genesis
curl -fsS http://localhost:9001/nym/<UNQUALIFIED_DID>
```

Indy VDR also documents a DID resolver endpoint:

```text
GET /1.0/identifiers/{DID or DID_URL}
```

The future `IndyVdrResolver` should call that endpoint for qualified
`did:indy` values, or `/nym/<DID>` for a simple local VON smoke test, then
translate the ledger response into the local `DidDocument` model. After that,
the prompt path is unchanged: DID resolution and cryptography happen at the
edge, while Typesec policy still controls reveal and inference.

## What Arcade Does

Arcade is closest to the agent-tool problem. It handles OAuth 2.0, API keys,
and user tokens for tools. In an agent setting, that means a user can authorize
Gmail once, Arcade can store and refresh the provider tokens, and an agent can
later call a Gmail tool on that user's behalf without the model seeing secrets.

Arcade also separates two boundaries:

```text
resource-server auth  protects access to the MCP server or gateway
tool-level auth       authorizes the specific third-party tool call
```

That distinction maps cleanly to Typesec. Arcade can answer:

```text
Has user@example.com authorized Gmail.ListEmails?
```

Typesec can then mint:

```rust
Capability<CanExecute, GenericResource>
```

where the resource id is `Gmail.ListEmails` or a local alias such as
`gmail/list`.

The repository's `ArcadeToolAuthEngine` is intentionally small. It maps a local
resource id to an Arcade tool name, asks the configured Arcade endpoint whether
the user's authorization is complete, and returns `PolicyResult::Allow` only
when the provider response is complete. Pending authorization is a denial with
the provider URL included when available.

```rust
let arcade = ArcadeToolAuthEngine::new(arcade_api_key)
    .with_tool_mapping("gmail/list", "Gmail.ListEmails");

let gmail = GenericResource::new("gmail/list", "tool");
let cap: Capability<CanExecute, GenericResource> =
    agent.request_capability(&gmail).await?;
```

The important design choice is that Arcade remains the OAuth/tool runtime, while
Typesec remains the local proof system. Arcade knows how to complete OAuth.
Typesec knows how to make the local tool handler require proof.

## What WorkOS Does

WorkOS is broader enterprise auth infrastructure. AuthKit and Connect cover
login, OAuth applications, SSO, user sessions, organizations, token issuance,
and token verification. WorkOS Fine-Grained Authorization extends RBAC into a
hierarchical, resource-scoped model for application objects such as
organizations, workspaces, projects, and apps.

For Typesec, the useful WorkOS split is:

```text
JWT claims     fast checks for org-wide roles and permissions
FGA API        precise checks for a specific action on a specific resource
```

That split fits Typesec's existing policy-composition model. The token can be
verified once and converted into a `JwtClaimsEngine`. The JWT engine can allow
obvious org-wide permissions and delegate everything else. The WorkOS engine can
then call the Authorization API for resource-specific checks.

```rust
let jwt_engine = Arc::new(JwtClaimsEngine::from_permissions(
    "user@example.com",
    ["org:view".to_string()],
));

let workos_engine = Arc::new(WorkOsFgaEngine::new(workos_api_key));

let engine = PolicyEngineBuilder::new()
    .add_engine(jwt_engine)
    .add_engine(workos_engine)
    .strategy(CombineStrategy::PriorityOrder)
    .build();
```

Typesec resource ids use a simple convention for WorkOS FGA:

```text
project/proj_123
workspace/ws_123
```

`WorkOsFgaEngine` parses the prefix as the resource type slug and the suffix as
the external resource id. A `write` capability request on `project/proj_123`
becomes a WorkOS-style permission check for `project:write` on that resource.

## The Integrative Architecture

The `typesec-integrations` crate puts these ideas behind the same
`PolicyEngine` trait used by RBAC, ODRL, and graph policies.

```text
OIDC/AuthKit access token
  -> JwtAuthenticator verifies signature, issuer, audience, expiry
  -> VerifiedSubject becomes the authenticated Typesec subject

Capability request
  -> JwtClaimsEngine handles fast org-wide permissions
  -> WorkOsFgaEngine handles app resource permissions
  -> ArcadeToolAuthEngine handles external SaaS tool authorization
  -> PolicyResult::Allow
  -> Capability<P, R>
  -> ProtectedTool<P, R, _> can run
```

Representative setup from `examples/provider_integrations.rs` looks like this:

```rust
let engine = PolicyEngineBuilder::new()
    .add_engine(Arc::new(JwtClaimsEngine::from_permissions(
        "user@example.com",
        ["read".to_string()],
    )))
    .add_engine(Arc::new(WorkOsFgaEngine::new(workos_api_key)))
    .add_engine(Arc::new(
        ArcadeToolAuthEngine::new(arcade_api_key)
            .with_tool_mapping("gmail/list", "Gmail.ListEmails"),
    ))
    .strategy(CombineStrategy::PriorityOrder)
    .build();
```

Then local tool code can be shaped around the capability:

```rust
fn gmail_list(_resource: &GenericResource) -> ToolFuture<'_> {
    Box::pin(async {
        // Call the actual MCP/Arcade/Gmail implementation here.
        Ok(())
    })
}

let resource = GenericResource::new("gmail/list", "tool");
let tool = ProtectedTool::<CanExecute, _, _>::new(
    "gmail.list",
    "List email messages",
    resource,
    gmail_list,
);

let cap: Capability<CanExecute, GenericResource> =
    agent.request_capability(&GenericResource::new("gmail/list", "tool")).await?;

tool.invoke(&agent, &cap).await?;
```

This is the central integration claim. WorkOS can say who the user is and what
app resource they can access. Arcade can say whether the user authorized the
external SaaS tool. Typesec can make the local implementation impossible to
invoke without carrying that authorization as a typed proof.

# `typesec-agent`

`typesec-core` stays dependency-light. It does not need `tokio`. The
`typesec-agent` crate wraps the core typestate agent in a higher-level
`SecureAgent` that exposes async capability requests and execution.

The unauthenticated constructor is:

```rust
let agent = SecureAgent::new(Arc::new(engine));
```

Authentication returns a new type:

```rust
let agent = agent.authenticate_with(Credentials::new("agent:bot", token), &jwt_auth)?;
```

Only `SecureAgent<Authenticated>` has:

```rust
request_capability::<P, R>(&self, resource: &R)
request_capability_with::<P, R>(&self, resource: &R, options: MintOptions)
execute(&self, cap: &Capability<P, R>, resource: &R, action)
```

`request_capability` awaits the async policy surface exposed by
`typesec-core`. Synchronous engines use the default async adapter, while
I/O-bound engines can override the async methods and avoid blocking the
executor. The `_with` variant plumbs `MintOptions` through, so an agent can
request a short-lived or revocation-bound capability without dropping down to
the core minting functions.

The `execute` method captures the project's main ergonomic pattern. It takes a
capability reference and a resource reference, logs the execution, and then runs
the action. The newer `ProtectedTool` wrapper applies the same idea to
agent-tool and MCP-style handlers: the tool advertises a required permission and
resource, and `invoke` requires the matching `Capability<P, R>`. A
`ToolRegistry` can hold multiple protected tools, list their specs for
discovery, and invoke one by name after downcasting the supplied capability back
to the tool's typed proof.

```rust
let tool = ProtectedTool::<CanExecute, _, _>::new(
    "gmail.list",
    "List Gmail messages",
    GenericResource::new("gmail/list", "tool"),
    gmail_list,
);

tool.invoke(&agent, &execute_cap).await?;

let mut registry = ToolRegistry::new();
registry.register(tool);
let specs = registry.list_specs();
registry.invoke("gmail.list", &agent, &execute_cap).await?;
```

The underlying `execute` method runs an async closure. The closure cannot be
reached through this method without a capability.

# `typesec-memory` — Marciana

An agent's durable memory is not merely a retrieval feature. It accumulates the
most sensitive material the agent has encountered, carries assertions across
sessions, and can turn one successful prompt injection into a standing source
of future instructions. A `user_id` predicate on a vector query is useful
scoping, but it does not answer the governing questions: which verified agent
may remember, recall, transform, share, or forget this record; for which
purpose; at which clearance; and with what evidence afterward?

Lido applies the existing Typesec model to that problem. The subsystem is named
**Marciana**, after Venice's Biblioteca Marciana: a library understood not as a
pile of text, but as an institution for provenance, custody, classification,
access, and stewardship. Its security core lives in the `typesec-memory` crate.
The realized v1 adapter lives in Grust and the authenticated edge in qg-rust.
The accepted extraction moves the memory-specific adapter and reusable service
assembly into standalone Marciana; qg-rust and qg-python remain consumers.
That division keeps authority, persistence, product composition, transport,
and framework integration in their proper homes.

## Memory is a resource

Every memory space implements the ordinary Typesec `Resource` contract:

```text
memory/user:alice/profile
memory/agent:planner/procedural
memory/team:research/shared
```

The existing RBAC, graph, and ODRL engines can therefore govern memory without
a parallel policy language. Each operation requires a different typed proof:

```rust
Capability<CanRead, MemorySpace>
Capability<CanWrite, MemorySpace>
Capability<CanDelete, MemorySpace>
```

The proofs are not interchangeable. Write authority does not imply delete
authority, and a capability for one space fails against another. They retain
the same lease, revocation, attenuation, and audit behavior as every other
Typesec capability. A planner can delegate a short-lived read capability to a
sub-agent without handing it write or forget authority.

The vault makes that distinction part of its API rather than an instruction in
a system prompt:

```rust
let write: Capability<CanWrite, MemorySpace> =
    mint_capability_for_id(&engine, subject, space.resource_id(), &options)?;

let id = vault.remember(
    &space,
    &write,
    MemoryDraft::new(
        MemoryKind::Profile,
        MemoryContent::text("prefers dark mode"),
        Provenance::Operator,
    ),
)?;
```

`MemoryVault` checks that the capability is active and bound to the target
space. When constructed with `with_policy`, it also rechecks policy at use time,
so a still-live proof does not silently ignore a purpose or governance change.
Production model/application code receives neither a capability constructor nor
the privileged raw store handle. Backend code is different: record serde,
`StoredRecord` debug formatting, and `MemoryVault::store()` can expose protected
plaintext and therefore remain inside the trusted persistence boundary.

## Labels travel with content

Scope answers whose memory this is. A label answers how sensitive its contents
are. Every stored record carries a runtime `Public`, `Internal`, `Sensitive`, or
`Secret` tag. Only the vault accesses the private content field directly;
trusted serde and debug formatting can still expose it. The typed Rust recall
path declares the maximum sensitivity of the destination context:

```rust
let recalled: Recall<Internal> = vault.recall::<Internal>(
    &space,
    &read,
    RecallQuery::text("display preference"),
    &RequestContext::default().with_purpose("support"),
)?;
```

Records at or below `Internal` arrive as typed hits. Hotter records arrive only
as `RedactedHit` metadata. `CanReadSensitive` can reveal through the guarded
escalation path up to `Sensitive`; **`Secret` remains sealed** because v1 does
not model a stronger reveal authority. At JSON and tool-call boundaries, where
a runtime string cannot become a Rust type parameter, `recall_at` applies the
same ceiling check dynamically.

Purpose is a separate gate. A record limited to `support` is absent from an
`analytics` recall even when the caller otherwise holds read authority. An
expiry becomes enforceable retention state: `reap_expired` requires delete
authority, tombstones the records, and emits the same audit trail as an explicit
forget. With the receipts feature, deletion can also produce signed evidence
for workflows that require offline verification.

Consolidation preserves information-flow labels. Replacing several facts with a
summary joins their labels, so a summary of `Sensitive` material is itself at
least `Sensitive`; transformation cannot launder it into a cooler context. The
entire supersede-and-replace plan is submitted through `MemoryStore::apply_batch`
as one unit, which transactional adapters can commit atomically.

## Provenance is part of the security model

Marciana records where a fact came from. A verified TypeDID envelope, a human
operator, a guarded tool result, a conversation, and raw model text do not begin
with the same trust. Raw model text is born quarantined, and ordinary recall,
neighborhood recall, semantic recall, and consolidation exclude quarantined
records by default. This is the defense against memory poisoning: an injected
sentence may be retained for inspection without silently becoming durable
truth that guides a later session.

That guarantee has an important v1 edge. The Rust query model can explicitly
request quarantined records, but Marciana does not yet expose a mandatory
promotion operation that requires `CanDeclassify`, nor does every consolidation
path require proof of promotion before quarantine can be cleared. Hosted use
must add that audited promotion boundary and prove quarantine propagation across
all derived records. The book treats this as unfinished security work, not as a
property inferred from the default query behavior.

## Governed source identity is vault-owned

Provenance describes how a draft presents itself; it is not proof that an
external catalog authorized the exact bytes written. TypeSec therefore keeps a
separate `GovernedSourceScope`, represented as a canonical lowercase
`sha256:` digest. Ordinary `remember` cannot attach one. The only normal API
that can is `remember_governed`, after capability, space, and configured-policy
checks and a host-supplied `GovernedSourceVerifier` decision.

The verifier receives a borrowed, externally nonconstructible request binding
the scope, capability subject, memory space, use-time request context, bounded
opaque evidence, and a domain-separated digest of the exact `MemoryDraft` the
vault will consume. It never receives the draft plaintext from TypeSec, and the
opaque evidence is never stored in the memory record. Marciana adapters can
prime an exact staged-draft allowlist with the public
`governed_source_draft_digest` helper instead of copying TypeSec's canonical
serialization contract. A verifier rejection, unavailable verifier, or
oversized evidence returns one fixed error and performs no write.

Governed cognition is deliberately distinct from local cognition.
`cognition_input_at` and `cognition_source_manifest` accept only records with no
governed scope. Their governed counterparts require every selected record to
carry one exact expected scope and expose that scope on the transient
`AuthorizedCognitionInput`. Application then requires the binding and freshly
resolved authority to agree, checks the exact scope again on authoritative
reload, includes it in record, binding, proposal, prepared-commit, audit, and
receipt digests, and attaches it to every derived record. Version 1 exists only
as the transient in-memory state of an unbound Rust builder; it is not a
supported serialized wire. Attaching either a local or governed binding
upgrades the proposal to schema 4, the first executable wire epoch. Every
serialized proposal must carry `effect`. Bound schemas 1 and 2 are rejected
rather than silently reinterpreted because their input field used the governed
grant digest where the immutable snapshot digest belonged. Bound schema 3 is
also rejected because it did not bind an explicit cognition effect. Removing a
scope cannot downgrade a bound proposal into old semantics. Ordinary
consolidation likewise preserves a unanimous scope and rejects mixed sources
instead of laundering them into an unscoped summary.

The privacy boundary is the vault API, not arbitrary persistence bytes.
`StoredRecord` keeps the field private and a compile-fail test prevents normal
callers from setting it, but trusted stores must deserialize and round-trip the
record. A store that accepts attacker-controlled serialized `StoredRecord`
bytes can therefore forge any private persisted field, including content and
scope. `MemoryStore::put`, `MemoryStore::get`, and `MemoryVault::store()` are
therefore privileged infrastructure seams, not application APIs; the backend,
database, and raw handles are part of the confidentiality and integrity TCB.
Production Marciana ingestion must use `remember_governed` with a configured
`GovernedSourceVerifier` over the exact draft digest, never deserialize an
arbitrary scoped record and insert it directly. Conformance tests establish
store behavior, not authenticity. Deployments with integrity-hostile storage
must authenticate records with a TypeSec-owned MAC or signature envelope before
deserialization and before returning them to the vault. Confidentiality-hostile
storage additionally requires encryption and key isolation; authentication
alone does not hide record content.

## Time, graph, and retrieval

A memory record distinguishes when it was observed from when it was valid.
Supersession invalidates an old assertion instead of overwriting history, so
"Alice lives in Venice" can remain inspectable as a past belief beside its
successor without being returned as current truth. Explicit forgetting is the
separate destructive path.

The in-tree `InMemoryStore` makes the contract easy to test and embed. The
feature-gated `GrustMemoryStore` adds entity relationships and neighborhood
recall. The v1 `querygraph-memory` adapter, currently located in Grust and used
as the behavior-preserving Marciana extraction source, carries the same
`MemoryStore` contract to persistent Turso/libSQL-backed Grust universal
tables. In every case, the graph or semantic index returns candidate record
identifiers; the vault decides whether content can be revealed. Retrieval can
narrow and rank a candidate set, but it cannot widen authority.

The `SemanticIndex` seam follows the same rule. Typesec ships a deterministic
`KeywordIndex`, while QueryGraph v1 proves an in-process `VectorIndex` with a
privacy-aware embedder. The index is not the source of truth and does not return
content. Remembering feeds it on a best-effort basis, forgetting prunes it, and
recall always returns through the vault's space, validity, quarantine, and label
checks.

Reference cognition is similarly constrained. Extractors and analytics produce
`MemoryDraft`s and `ConsolidationPlan`s; they do not mutate the store directly.
The deterministic `RuleExtractor` and local-model `OllamaExtractor` demonstrate
that raw model output remains an untrusted proposal until authorized code sends
it through `remember` or `consolidate`. The v1 adapter's reference analytics
are also **plan producers only**. Distributed cognition must preserve that inert
proposal boundary: `MemoryVault::apply_cognition` freshly authorizes and
validates the proposal before handing an opaque prepared commit to the trusted
store transaction. The proposal carries the shared typed effect explicitly:
`Mutated` means an actual record change, while `NoChange` means the full
governed evaluation completed without one. A no-change decision still traverses
binding validation, current policy and authority, authoritative source reload,
manifest comparison, source preconditions, and vault preparation. Its atomic
backend transaction persists the job, audit, and immutable outcome with zero
record operations and zero index-outbox rows. If the transaction committed but
its reply was lost,
`recover_cognition_outcome` accepts only the exact job and proposal digest,
checks a current `CanWrite` capability and policy before lookup, and discloses
validated historical evidence without reconstructing a proposal, rerunning
mutation authority, or applying a second write. Lookup absence, conflicts,
corruption, and adapter failures deliberately share one unavailable result.

That boundary is deliberately narrow and bounded. Network and model-produced
JSON enters through `CognitionProposal::from_json_slice`, which rejects an
oversized body before parsing; proposal and nested cognition types reject
unknown fields. Application independently resolves the exact job, native
algorithm and version, governed scan, immutable snapshot, effective projection,
source manifest, verified TypeDID request, subject, purpose, and the exact
vault-owned governed source scope (or explicit absence for local input).
Its durable idempotency identity contains only the space, job, and an opaque
digest of the authority scope. Fixed budgets cover proposal bytes, source
records and source IDs, projections, mutations, cloned lineage, evidence, and
affected IDs. An `Applied` backend outcome must carry the exact audit the vault
just prepared. An `AlreadyApplied` outcome instead discloses an immutable
historical commit: its canonical shape, authority-scoped identity, proposal,
binding, source, TypeDID, governed-scan, authorization, evidence, and affected
IDs—including the optional governed source scope—must match, while historical
preparation time and policy-decision evidence remain those committed by the
original transaction. Both statuses are orthogonal to effect. `Mutated`
requires nonempty canonical affected IDs and distinct prior/resulting memory
versions. `NoChange` requires empty affected IDs and equal memory versions.
Outcome and audit effects must match, so neither empty IDs nor version equality
is treated as the discriminator.

Audit and receipt evidence now have explicit, exact schemas. Audit schema 3
records the composite governed source scope, governed scan grant/proof digest,
independent immutable `snapshotDigest`, original authorization-receipt digest,
`authorityRevalidatedAt`, `preparedAt`, and the explicit effect. Grant and
snapshot digests must be canonical and different, preventing a valid-looking
grant from being copied into both roles. These fields are included in the
TypeSec-owned prepared-commit digest profile v5. Proposal-bearing commit and
retry paths match them exactly; proposal-free recovery validates their
canonical role, effect, and phase shape while remaining inside the documented
trusted-store boundary.
TypeSec stamps the completed authority revalidation after its own validation
succeeds; an adapter cannot supply this trusted phase time. A
provider-observation timestamp, when present, remains distinct provider
evidence. The TypeSec timestamp is historical evidence, not idempotency
identity: a later authorized retry may revalidate at a new time but must
receive the original committed audit unchanged.

Proposal v4, audit v3, receipt v3, and prepared-commit profile v5 form the first
supported executable cognition epoch. Superseded bound proposal, audit,
receipt, and prepared-commit schemas are rejected rather than promoted;
proposal work is explicitly replanned from currently authorized input where
replanning is possible.

Signed cognition receipt schema 3 carries the same distinct evidence and
effect plus the authoritative backend `committedAt` and a stable, distinct
first `issuedAt`. The shared
`CognitionEffect` enum prevents the memory and receipt crates from inventing
parallel wire vocabularies. Its constructor accepts one complete claims value
and validates every required field before returning; callers can no longer
receive a partial value from `CognitionCommitReceipt::new`. The resulting
receipt is opaque and exposes read-only accessors. Its mutable public claims
type remains untrusted constructor input, while a private exact wire DTO makes
direct decoding reject unknown fields and invoke the same semantic validator.
Issuers and verifiers validate again at their trust boundaries.

Validators require `authorityRevalidatedAt <= preparedAt <= committedAt <=
issuedAt < expiresAt`. Verification begins at `issuedAt`; expiry remains
exactly `preparedAt + TTL`, independently of `committedAt`, so late issuance
shortens rather than extends validity. `ReceiptIssuer::issue_cognition` checks
an explicit caller-supplied clock but does not embed it. Re-signing identical
persisted claims before expiry therefore produces identical token bytes.
Unversioned, schema-v1, schema-v2, unknown-field, and semantically invalid
receipt bytes all fail closed.

Marciana owns first-issuance persistence after the backend commit. It must
guardedly and idempotently store either complete receipt claims or the first
signed token, then reuse that record after response loss. TypeSec's recovered
historical outcome does not reconstruct `issuedAt`, and Marciana must never
derive it from `committedAt`. A future backend commit or issuance timestamp is
not normalized: issuance fails as not-yet-valid until local time catches up.

`CognitionProposal` also has a fixed-shape, payload-redacted `Debug` surface:
logs receive only schema, effect, joined label, mutation/evidence/source
counts, and binding presence. Job and algorithm strings, source identifiers,
digests, drafts, replacement drafts, evidence strings, and binding contents are
never formatted.
These are TypeSec security rules; they do not introduce a Cognee runtime,
store, adapter, or wire-compatibility surface.

Strict cognition decoding is also a schema boundary, not an invitation to
discard data. Recursive unknown-field rejection reaches shared nested domain
types such as memory drafts, content, entities, and provenance, which may also
appear in stored or cross-service documents. Before deploying the stricter
decoder over older data, inventory and validate those documents, transform any
extra fields through an explicit versioned migration, and only then advance
readers and writers together. Future intentional fields require a schema
version and migration; they must not depend on an older reader silently
ignoring them.

## The guarded agent surface

Marciana memory operations are normal protected tools:

```text
memory.remember   -> write  -> resource from the space argument
memory.recall     -> read   -> resource from the space argument
memory.forget     -> delete -> resource from the space argument
```

`memory_bindings()` registers those mappings with the same deny-by-default
`ToolCallGuard` used for OpenAI, Anthropic, LangChain, Pydantic AI, and MCP.
`MemoryToolRouter` validates the normalized request again, mints the
operation-specific capability through the configured policy engine, and only
then calls the vault. The CLI exposes the path through `typesec memory-serve`;
Python has `MemoryGate`; and `typesec-wasm` provides `WasmMemoryVault` for the
in-memory web boundary.

The realized QueryGraph service preserves the same sequence across a network:

```mermaid
flowchart LR
    agent["Pydantic AI v2 agent"] --> envelope["TypeDID signed envelope"]
    envelope --> auth["qg-rust authentication"]
    auth --> guard["TypeSec ToolCallGuard"]
    guard --> router["MemoryToolRouter"]
    router --> vault["MemoryVault"]
    vault --> adapter["querygraph-memory"]
    adapter --> grust["Grust on Turso/libSQL"]
    grust --> adapter
    adapter --> vault
    vault --> agent
```

qg-python keeps the Ed25519 signing seed in typed runtime dependencies. qg-rust
accepts the verified signing DID—not a caller-supplied JSON subject—as the
policy principal. The signature binds sender, recipient, action, exact route,
and body digest. Authentication failures return `401`; an authenticated subject
denied by TypeSec receives a `403` receipt.

The executable proof remembers a governed result as one authorized specialist,
terminates and restarts qg-rust, recalls the durable record as a differently
credentialed supervisor, and denies a validly signed outsider. This is a real
restart-persistence and identity-bound authorization proof, not a claim that
the service is already a hosted multi-tenant product.

## The exact v1 boundary

Marciana v1 is complete at the durable local-service boundary. It includes the
vault, runtime labels, clearance-typed recall, redaction and guarded reveal,
purpose filtering, retention, tombstones and receipts, provenance quarantine,
bi-temporal supersession, guarded agent tools, Python and WASM surfaces, Grust
reference storage, a versioned backend conformance corpus, transactional
consolidation, reference extraction, semantic-index hooks, persistent Turso,
identity-bound qg-rust routes, and the Pydantic AI demonstration.

The following limits are equally part of the contract:

- `MemoryId::next()` is monotonic only within one process. A restarted process
  that writes into an existing durable store can collide with an older id until
  the durable-id contract is upgraded.
- TypeDID signatures bind identity, route, action, recipient, and body, but v1
  does not durably claim a replay nonce across replicas. Durable cross-replica
  replay protection remains post-v1.
- The Turso/Grust adapter pushes only memory-space equality into the backend.
  The shared conformance-pinned matcher applies the remaining query dimensions
  after retrieval.
- QueryGraph's `VectorIndex` is in-process and nonpersistent. Persistent,
  tenant-scoped LanceDB ANN is future work; ANN remains a ranking aid rather
  than an authorization mechanism.
- Reference extraction and analytics produce inert plans only. There are no
  distributed Sail cognition jobs in v1.
- Tenant isolation is enforced by TypeSec at the vault boundary. V1 has no
  hosted multi-tenant control plane, physical isolation tiers, quotas,
  migrations, backup/restore program, or SLO-backed service.
- The v1 `querygraph-memory` `RELATES` representation identifies an edge by its
  structural `(from, label, to)` shape. It cannot preserve two assertions that
  differ only by `fact_id`; explicit assertion identity and fuller lineage are
  post-v1 schema work.
- Quarantine exclusion is the safe default, but mandatory audited
  `CanDeclassify` promotion and quarantine propagation through every derived
  record are not complete.
- `CanReadSensitive` reveals through `Sensitive`; `Secret` records need
  `reveal_secret` with `CanReadSecret`.

These limits are not reasons to weaken the v1 claim. They make the claim
reviewable: Lido delivers governed, persistent agent memory with a tested
end-to-end proof, while durable identifiers, replica-safe replay, persistent
ANN, assertion-level lineage, distributed cognition, and hosted operations
remain named work with explicit acceptance gates.

# Does a hidden match take a place?

Alice has three notes about espresso. The most recent one records
a preference that only internal readers may see. The two earlier
notes are public. A public reader asks for one result.

If we take the newest note and then check its label, the answer
is empty. Yesterday, before the new note existed, the reader saw
a perfectly good public answer. What just gave away the existence
of the private note?

Try a second fix. Return a redacted stub. Now the reader knows that
the private note contains the word *espresso*. The search itself
revealed that fact. A listing of the space can acknowledge a record
without saying which words it matches. A text query needs a stricter
rule.

## Run the experiment

Use TypeSec 1.1.0 with an OxCaml 5.4.0+ox switch and Dune 3.22 or
newer. Install the libraries in the
[OxCaml instructions](https://github.com/querygraph/typesec/blob/v1.1.0/oxcaml/README.md)
and the `aurox` 0.3.0 package from
[The Vox Guide](https://firstpair.org/read/vox/). Vox is the name
of the verifier and its command. The native module is `Aurox`.
The running agents use an in-memory store. You can run both without
a language model, proof assistant, network service or container.

From the TypeSec checkout run

```sh
eval "$(opam env --switch=5.4.0+ox --set-switch)"
cd oxcaml
dune exec examples/memory_agent/memory_agent.exe
export TYPESEC_VOX=1
dune exec examples/vox_memory/vox_memory.exe
dune runtest examples/vox_memory vox/test
```

The first agent exercises the tool router. Try to write as a
reader. The guard refuses. The keeper writes “Alice prefers
espresso”. At internal clearance the keeper gets the text back.
A public listing has zero hits and one redacted entry.

The [second agent](https://github.com/querygraph/typesec/blob/v1.1.0/oxcaml/examples/vox_memory/vox_memory.ml)
writes C, then B. It searches before and after adding A.

| Rank after insertion | Note | Label |
| --- | --- | --- |
| 1 | A. Espresso preference | Internal |
| 2 | B. Espresso beans | Public |
| 3 | C. Espresso roast | Public |

You should see these five lines.

```text
Reader write denied
Public listing returned B, C and one redacted stub
Public text search returned B, with or without A
Internal text search returned A
Inline, fresh and pooled searches agree
```

Ask for A by ID. The agent calls `Vault.recall_ids_at` with just
that ID and checks that a public reader gets the same stub as in
the listing. Now search for *Espresso*. Even a stub for A would
give away a word in the note. The public answer starts with B
and contains no stub.

Each successful read must emit one audit event. A read in Bob’s
space with the capability for Alice must fail before the store
sees a query. The agent checks both conditions. It compares the
whole reply from a Vox vault with the ordinary sequential vault
for limits zero, one, two, four and no limit.

## Put Vox in a vault

Link `typesec`, `typesec.memory`, `typesec.vox` and `aurox`. Create
the trusted store and policy engine as before. Choose the parallel
selector when constructing the vault.

```ocaml
let parallel ?pool ~jobs ~grain () =
  Typesec_vox.create_vault ?pool ~jobs ~grain store
  |> Typesec_memory.Vault.with_policy engine

let vault = parallel ~jobs:2 ~grain:1 ()
```

Call `Vault.recall` with the same space, capability, query, context
and typed clearance as before. The optional `pool` lets a single
coordinator reuse workers within `Aurox.Parallel.with_pool`.
Keep a pooled vault inside that scope. The example uses a tiny
grain to give several workers a share of three records. Measure
a useful grain on your own rankings.

The vault checks the capability and policy. For a text or entity
query, it asks the store for all ranked candidates. It supplies
the same purpose, space, quarantine setting, validity time and
retention clock to the selector and the final check. The
[adapter](https://github.com/querygraph/typesec/blob/v1.1.0/oxcaml/vox/typesec_vox.ml)
freezes the ID, label and five facts per record. Workers receive
no note text. They apply the following decision and ordered search.

```ocaml
let decide ceiling r =
  match Verified.verdict r.inside r.unrestricted r.valid r.expired r.allowed with
  | Outside | Quarantined | Invalid | Expired | Denied -> None
  | Visible ->
      let within, _ = Verified.labels r.level ceiling in
      (* Content-selected searches must suppress, even if reporting
         an above-clearance stub would be legal for a direct lookup. *)
      match Verified.disclosure within false with
      | Reveal -> Some r.id
      | Suppress | Redact -> None

let search ?pool ~jobs ~grain ~limit ~ceiling rows =
  Aurox.Ordered.filter_map ?pool ~jobs ~grain ~limit (decide ceiling) rows
```

For A, the five tests pass and `within` is false. The second
argument to `disclosure` is also false. It means the caller may
not even report a hidden match. The answer is `Suppress`. For B
and C the answer is `Reveal`. Ordered selection takes the prefix
of **visible IDs**. Finishing C first cannot move it ahead of B.

The vault scans the original snapshot in rank order to find each
proposed ID. It checks eligibility and clearance again before
releasing that record. A repeated ID requires a separate visible
occurrence. Asking for a hidden, missing or out-of-order occurrence
fails the read. A faulty selector could still omit B. We need a
stronger property than checking each returned hit.

## Who proves the order?

The TypeSec developer writes the OxCaml decision above. Vox reads
the typed matches, actual arguments and branches from a native
build. It writes their representation and routine cases in AnTT.
The library author has already proved how range collection restores
rank order. The client proof connects this particular decision to
that result. Its `source_hidden` theorem lets us insert invisible
records anywhere in a fixed ranking without changing any visible
prefix. We can choose different partitions and completion orders
on the two sides.

Try a smaller change first. Replace `false` in the disclosure call
with `true`. For A the decision becomes `Redact`. The match still
returns `None`. Every output line above would stay the same. The
proof checks the disclosure action separately. Vox can report
`V104` and the two different actions even though the list of IDs
does not change.

Vermod gives the author a choice of proof languages. Both routes
must agree with the two files that ordinary builds use,
`crates/typesec-memory/src/verified.rs` and
`oxcaml/memory/verified.ml`.

- With **slean and LeanOx**, write the functions and laws in Lean.
  LeanOx checks the declarations. slean replays the export.
  Vermod generates Rust and OxCaml. The observers run both.
- With **Rattle and Vox**, write the three Rattle functions and
  their contracts. Write one specification in AnTT for both
  implementations. Rattle proves its contracts and a program
  checking every proposed answer. Vox checks the typed OxCaml
  tables and search caller. A short handwritten law joins the
  three table equalities. This route uses no Lean.

Here is the shared rule for the three disclosure stamps. The
author supplies the constructors in the order suppress, redact,
reveal. The rule can then serve two languages with different names
for the stamps.

```antt
abbrev pub discloseBy : {A : Type 0} → A → A → A → Bool → Bool → A
discloseBy argSuppress argRedact argReveal argFits argReport =
  cond argFits argReveal (cond argReport argRedact argSuppress)
```

## Reproduce the proofs

Follow the [TypeSec verification setup](https://github.com/querygraph/typesec/blob/v1.1.0/docs/formal-verification.md)
for the default pair and the
[Rattle and Vox setup](https://github.com/querygraph/vermod/blob/9484a5e5cf72d64d06bd55fc7036d9dcd5ccc104/antt/README.md)
for the second. Rattle needs an existing compiler and Bazel on
x86-64 Linux. Both AnTT tools must be available. The initial
dependency check can take time. The driver reuses the compiler.
From the repository root, choose a command.

```sh
python3 scripts/verify_modules.py
python3 scripts/verify_modules.py --pair rattle-vox
python3 scripts/verify_modules.py --pair both
```

The last command compares 16 pairs of labels, 32 combinations of
the five facts and four disclosure cases. Inspect
`target/vermod-vox/check_rows.rt`. The forty-ninth call checks
`disclosure(false, false)`. On a mismatch the program would return
49. Rattle must prove that it always returns zero. Inspect
`target/vermod-vox/report.json` for the two AnTT kernels and the
82 claims on the Vox side. [Verified Modules](https://firstpair.org/read/vermod/)
follows a deliberately faulty row through both tools.

What if the index drops B before either implementation sees it?
Both could agree on the wrong answer. The proof starts with the
ranking supplied to the selector and assumes truthful facts. The
index, capability and policy checks, clock, metadata conversion,
compilers, runtime and audit need their own evidence. Returning
the same IDs says nothing about timing or logs.

# `typesec-integrations`

The integrations crate is intentionally outside `typesec-core`. Provider
adapters need HTTP clients, JWT validation, provider-specific endpoints, and
credential handling. The core crate should not own those dependencies.

The crate currently contains six modules:

```text
http          small injectable JSON HTTP client abstraction
jwt           OIDC/JWT verification and JWT-claims policy engine
workos        WorkOS FGA policy engine
arcade        Arcade-style tool authorization policy engine
pydantic_ai   capability metadata for Pydantic AI v2 tools
did           DID documents, encrypted prompt envelopes, and Ollama bridge
```

The `http` module provides `ReqwestHttpClient` for production use plus
`StaticHttpClient` and `RecordingHttpClient` for tests and examples. This lets
the example exercise provider-like behavior without real credentials:

```rust
let workos_http = StaticHttpClient::new().with_response(
    "https://api.workos.test/authorization/organization_memberships/user@example.com/check",
    json!({ "authorized": true }),
);
```

The JWT module has two layers. `JwtAuthenticator` validates a token against a
JWKS endpoint, issuer, audience, algorithm list, and expiry. Once a token is
verified, `VerifiedSubject` carries the subject, organization id, membership
id, role, and permissions. `JwtClaimsEngine` then acts as a fast policy engine
for permissions already embedded in the token.

The WorkOS module translates a Typesec resource id into a WorkOS FGA check.
For example:

```text
resource: project/proj_123
action:   write
check:    project:write on project/proj_123
```

The Arcade module handles external tool authorization. It maps local resource
ids to Arcade tool names and only allows execution when the provider reports a
completed authorization:

```rust
let arcade = ArcadeToolAuthEngine::new(arcade_api_key)
    .with_tool_mapping("gmail/list", "Gmail.ListEmails");
```

The DID module handles decentralized identifiers and encrypted prompt
envelopes. It exposes a resolver trait and a key-store trait so real DID
methods and production cryptography can be added without changing the Typesec
capability path:

```text
DidResolver  -> DidDocument
DidKeyStore  -> verify/decrypt envelope
Gateway      -> SecureValue<Sensitive, String, GenericResource>
PolicyEngine -> Capability<AiCanInfer, _> and Capability<CanReadSensitive, _>
Ollama       -> receives plaintext only after typed authority exists
```

TypeDID extends that DID boundary from prompt-only messages to agent
communications. `TypeDidProfile` negotiates the secure envelope profile,
`TypeDidConversation` binds the outer task, session, or room id plus protocol,
mode, and profile into the envelope signature, and `TypeDidGateway` opens
encrypted opaque payload bytes as `SecureValue<Sensitive, Vec<u8>,
GenericResource>`. Transport adapters such as `A2aTypeDidAdapter`,
`AcpTypeDidAdapter`, `BandSecureEnvelopeAdapter`, and `HttpTypeDidAdapter` keep
A2A, ACP, BAND, and HTTPS responsible for their own lifecycle while TypeDID
owns cryptographic sender/recipient binding and the Typesec policy handoff.

The same boundary applies to Python agent frameworks. LangChain and Pydantic AI
should not reimplement DID cryptography or become policy engines. Instead, a
Rust `TypeDidGateway` or future native Python binding should produce a verified
message view, and framework adapters should use `typesec check --json` or the
native Python gate to decide whether a tool may see the payload. The
`examples/typedid_framework_adapters.py` example shows this shape without
depending on either framework: a LangChain-style middleware wrapper and a
Pydantic-style dependency object both gate the verified TypeDID message before
tool invocation.

These engines are not special cases in the capability system. They implement
the same `PolicyEngine` trait as RBAC, ODRL, and graph policies. That is the
point: external OAuth and enterprise authorization decisions become ordinary
inputs to `mint_capability`.

This pattern is small enough to be adopted by application code directly. A
database write wrapper can require a write capability. A vector-store retrieval
wrapper can require a read capability. An outbound HTTP publisher can require an
exfiltration capability.

The crate also includes `AgentBuilder`, which can wrap a single engine or build
a composed engine from a primary and fallback. The default composed behavior is
priority order: the primary decides unless it delegates.

# RBAC

The `typesec-rbac` crate implements role-based access control from YAML. A
policy has roles and assignments:

```yaml
roles:
  - name: analyst
    permissions: [read, read_sensitive]
    resources: ["reports/*", "metrics/*"]
  - name: admin
    inherits: [analyst]
    permissions: [delete, delegate]
    resources: ["*"]

assignments:
  - subject: "agent:data-pipeline"
    roles: [analyst]
```

The engine compiles this into subject grants. Role inheritance is flattened
during construction, not recomputed from scratch at every check. A request then
checks:

```text
subject -> assigned roles -> effective grants -> permission and glob match
```

The glob matching is intentionally simple. Resource patterns such as
`reports/*`, `employee/**`, and `*` are enough for the first version. The code
uses the `glob` crate rather than ad hoc string prefixes.

RBAC is the system's practical baseline. It answers common operational
questions:

```text
Can agent:data-pipeline read reports/q1?
Can agent:deploy-bot write code/main.rs?
Can agent:superuser delete anything?
```

The crate also contains code generation support. `typesec generate` can emit
typed Rust structs from an RBAC policy. This is one of the paths toward the
larger promise: if a role is renamed in policy, code referring to the old typed
role should fail to compile.

# ODRL

The `typesec-odrl` crate implements a focused subset of the Open Digital Rights
Language. ODRL is useful for AI agents because it can express obligations,
prohibitions, and contextual constraints.

A policy can say:

```yaml
policies:
  - uid: "policy:ai-agent-001"
    type: Set
    rules:
      - type: permission
        assignee: "agent:summarizer"
        action: read
        target: "asset:customer-data"
        constraints:
          - leftOperand: purpose
            operator: eq
            rightOperand: "analytics"
      - type: prohibition
        assignee: "agent:summarizer"
        action: exfiltrate
        target: "asset:customer-data"
```

This says the summarizer can read customer data for analytics, but cannot
exfiltrate it. That distinction matters for agents because the same underlying
data may be safe to summarize internally and unsafe to send outside the system.

The ODRL engine evaluates subject, action, target, and constraints. Constraints
are evaluated against a `ConstraintContext`, which can include purpose,
date-time, and custom key values. The engine indexes rules at construction by
assignee and action, with a same-assignee fallback for ODRL `use` wildcard
rules; target globs and constraints are still evaluated at decision time. The
CLI exposes `--purpose` for the common case.

Conflict resolution is conservative:

```text
prohibition beats permission
```

If a matching prohibition passes its constraints, the result is a deny. If a
permission matches and no prohibition overrides it, the result is allow. If no
rule applies, the result is delegate.

The crate also emits structured ODRL audit events. These include the policy UID,
matched rule type, subject, action, target, verdict, and constraint evaluation
results. This gives operators a reason trail, not just a final boolean.

# Macros

The `typesec-macro` crate sketches two developer-experience paths.

The first is a derive macro:

```rust
#[derive(TypesecRole)]
#[role(permissions = "read,write", resources = "code/*")]
pub struct Engineer;
```

The second is an inline policy macro:

```rust
policy! {
    role Analyst {
        can [read, read_sensitive] on ["reports/*", "metrics/*"];
    }
    role LeadAnalyst extends Analyst {
        can [write] on ["reports/drafts/*"];
    }
}
```

`extends` flattens inherited permissions and resource patterns at macro
expansion time, matching the RBAC YAML model while keeping the generated `Role`
impls as simple static slices.

Macros are not the security core. The core is capabilities and policy-engine
minting. The macros are there to make typed policy declarations less tedious
and to give future generated code a natural shape.

# CLI

The CLI is the bridge for humans, scripts, and non-Rust agents. It has four
commands:

```text
validate   parse and validate a policy YAML file
check      evaluate one subject/action/resource query
generate   emit typed Rust code from an RBAC policy
run        simulate agent execution under policy
```

The `check` command is especially important because it makes Typesec usable from
Python or shell without native bindings:

```sh
cargo run -q -p typesec-cli -- check \
  --policy policies/rbac-example.yaml \
  --subject agent:data-pipeline \
  --action read \
  --resource reports/q1
```

An allow exits successfully and prints an allow result. A deny exits with status
`1`. A delegate exits with status `2`. That makes the command a simple policy
oracle for external tools.

For agent wrappers that should not parse human output, the same check can emit
JSON:

```sh
cargo run -q -p typesec-cli -- check \
  --policy policies/rbac-example.yaml \
  --subject agent:data-pipeline \
  --action read \
  --resource reports/q1 \
  --json
```

That prints a stable decision object with fields such as `decision`, `allowed`,
`subject`, `action`, `resource`, and the detected `format`, while preserving the
same exit codes. This closes the earlier machine-readable CLI gap and makes
`typesec check --json` the recommended boundary for Python and shell agents.

The format is detected from YAML shape unless `--format rbac` or
`--format odrl` is passed explicitly. ODRL checks can receive a purpose:

```sh
cargo run -q -p typesec-cli -- check \
  --policy policies/odrl-example.yaml \
  --subject agent:summarizer \
  --action read \
  --resource customer-data \
  --purpose analytics
```

The Python tests exercise both the exit-code boundary and the JSON boundary, so
the CLI contract is checked from the same subprocess seam that non-Rust agents
use.

`typesec run` can also execute a multi-agent scenario file:

```yaml
scenario:
  name: rbac smoke
  policy: ./policies/rbac-example.yaml
  format: rbac
  steps:
    - agent: agent:data-pipeline
      action: read
      resource: reports/q1
      expect: allow
    - agent: agent:data-pipeline
      action: write
      resource: reports/q1
      expect: deny
```

Run it with:

```sh
cargo run -q -p typesec-cli -- run --scenario scenario.yaml
```

The trace authenticates each listed agent with the local simulation token,
checks the requested action/resource pair, and prints whether each optional
`expect` value matched the actual `allow`, `deny`, or `delegate` result. Any
expectation mismatch makes the command exit nonzero after printing the trace.

# Examples

Typesec includes examples at several layers: pure Rust RBAC, pure Rust ODRL,
OAuth-provider integration, and company-graph integrations that show how an
agent tool boundary might look in a larger system.

## RBAC Agent

The RBAC example shows an authenticated agent requesting a capability and then
executing a protected action. The interesting part is not the business object.
The interesting part is the call shape: the protected operation is not called
until after policy has minted a capability.

The example also demonstrates denial. An agent assigned to a role with read
permissions cannot use a write permission unless the policy grants it.

The updated RBAC example also demonstrates the SecLib-inspired data container.
It protects a report summary as `SecureValue<Sensitive, String, GenericResource>`,
maps it to a length digest while it remains opaque, denies declassification for
the ordinary analyst, and then allows a `privacy_reviewer` role to declassify
the digest after policy mints `Capability<CanDeclassify, GenericResource>`.

## ODRL Agent

The ODRL example demonstrates contextual policy. Purpose matters. A read for
analytics may be allowed while a read for billing delegates or denies. An
exfiltration action can be prohibited even if a different action on the same
target is allowed.

## OAuth Provider Integrations

The provider integration example is the concrete demonstration of the Arcade
and WorkOS architecture described above. It does not require live provider
credentials. Instead, it uses `StaticHttpClient` to stand in for WorkOS and
Arcade responses while still exercising the same policy-engine and
capability-minting path.

Run it with:

```sh
cargo run -p typesec-cli --example provider_integrations
```

The example composes three engines:

```rust
let engine = PolicyEngineBuilder::new()
    .add_engine(jwt_claims)
    .add_engine(workos)
    .add_engine(arcade)
    .strategy(CombineStrategy::PriorityOrder)
    .build();
```

The flow demonstrates three grants:

```text
read org/acme              allowed from JWT claims
write project/proj_123     delegated to mocked WorkOS FGA
execute Gmail.ListEmails   delegated to mocked Arcade tool auth
```

The final step invokes a `ProtectedTool<CanExecute, _, _>`. That is the key
piece of the example: after the provider engines allow the tool execution,
Typesec still requires the local tool implementation to receive the typed
execute capability before it can run.

## Company Graph with Grust and Sail

The company graph example is the most complete integration. It models a company
hierarchy:

```text
employee:evelyn CEO
  <- REPORTS_TO employee:priya VP Engineering
      <- REPORTS_TO employee:marco Engineering Manager
          <- REPORTS_TO employee:nia Senior Software Engineer
          <- REPORTS_TO employee:omar Data Engineer
```

The policy assigns different graph-writing powers to different agents:

```text
agent:executive-chief   writes executive data, company graph, and sensitive network
agent:hr-onboarding     writes non-executive employees and reporting lines
agent:employee-nia      writes only Nia's public self-service profile
```

The Rust example uses the `grust` facade to build a backend-neutral property
graph and to write the graph through the Sail adapter when a Sail SparkConnect
server is available at `127.0.0.1:50051`. If Sail is not running, the example
still demonstrates the Typesec decisions and prints the graph.

In the 2026-08-09 cross-stack release gate, QueryGraph supplied its exact
optimized graph-enabled Sail `c5309365` executable. The live path preserved the
HR executive-node and employee sensitive-network denials, authorized only the
tenant org-graph aggregate resource, and wrote all 5 nodes and 4 edges. That
gate also exposed and verified the Grust fix that maps a schema-declared string
`id` onto the one structural typed-table column instead of creating a duplicate
unqualified field. Typesec records this evidence without maintaining a second
Sail source pin.

The import shape is:

```rust
use grust::prelude::*;
use grust_sail::{SailConfig, SailGraphStore};
```

The prelude pulls in the core graph types; the Sail adapter types
(`SailConfig`, `SailGraphStore`) come from the separate `grust-sail` crate.

## Python LangChain-Style Tool Gating

The Python example is intentionally self-contained. It does not require
LangChain to be installed and it does not call an LLM. Instead, it uses the
shape of a LangChain tool wrapper:

```text
tool call requested
  -> TypesecGate.allowed(subject, action, resource)
  -> cargo run -q -p typesec-cli -- check ...
  -> only then mutate the graph
```

This is a realistic integration boundary. Python agents can ask the Rust CLI
for a policy decision before calling a tool. The Python code treats exit code
`0` as allow and any nonzero exit code as blocked. A denied tool call raises
`PermissionError` before the graph mutates.

This is not as strong as Rust's type-level API, because Python cannot enforce
the same phantom-type proof. But it gives Python systems a practical, testable
gate today.

# Tests and Validation

The repository has tests at several levels.

Core unit tests check that capabilities carry the right subject and resource,
that read and write capability types differ, and that denied engines do not mint
capabilities.

Typestate tests check that authentication transitions from unauthenticated to
authenticated and that empty subjects fail.

Agent tests check the full flow:

```text
construct agent
authenticate
request capability
execute with capability
```

RBAC tests cover role grants, inheritance, unknown subjects, and denials. ODRL
tests cover allowed purpose, wrong purpose, prohibition, and delegation for
unknown subjects.

Integration tests in `crates/typesec-agent/tests/integration.rs` exercise the
agent layer across more realistic scenarios. Provider integration tests in
`crates/typesec-integrations/tests/provider_composition.rs` check the public
WorkOS, Arcade, JWT, and capability-composition path. Python smoke tests in
`tests/python/test_cli_policy.py` exercise the CLI as a policy oracle.

Marciana adds a security-focused matrix of its own. The audited
`typesec-memory` all-features suite includes unit, integration, compile-fail,
graph-integration, and doctest coverage. Compile-fail cases prove that external
code cannot access a stored record's content field directly or recall without
the required capability; trusted serde, debug, and raw-store surfaces remain
outside that claim. Runtime cases cover space binding, clearance and redaction,
`Secret` sealing, purpose filtering, quarantine defaults, label joins,
transactional consolidation, retention, forgetting, graph neighborhoods,
semantic ranking, guarded tool routing, and proposal-free response-loss
recovery with anti-oracle and tamper checks. The versioned conformance corpus
is run against both `InMemoryStore` and `GrustMemoryStore` in tree.

The cross-repository v1 proof tests a second boundary: `querygraph-memory`
passes the same corpus on persistent Turso/Grust storage; qg-rust tests exact
TypeDID route/body/identity binding, authorization denial, and close/reopen
persistence; and the qg-python Pydantic AI demonstration proves specialist
write, process restart, supervisor recall, signed-outsider `403`, and unsigned
caller `401` without requiring a provider API key. These tests establish the
durable local-service claim. They do not stand in for the post-v1 replica,
persistent-ANN, assertion-lineage, or hosted-operations gates.

Benchmark and fuzz tooling cover the hot paths and parser boundaries:

```sh
cargo bench -p typesec-core --bench policy_check
cargo bench -p typesec-rbac --bench rbac_check
cargo bench -p typesec-odrl --bench odrl_check
cargo fuzz run rbac_yaml -- -max_total_time=300
cargo fuzz run odrl_yaml -- -max_total_time=300
```

The workspace-level verification surface remains:

```sh
cargo check --workspace
cargo test --workspace
cargo check -p typesec-cli --example provider_integrations
cargo run -q -p typesec-cli --example provider_integrations
```

The Grust/Sail example has its own focused check:

```sh
cargo check -p typesec-cli --example company_graph_grust_sail
```

The release process runs these checks together with all-feature, Python, WASM,
memory-conformance, and book validators before a tag or package publication.

# What We Improved

The archived improvement notes in `docs/completed/improvements.md` record a
useful snapshot of the early engineering work.

The workspace was upgraded to Rust 2024. Compiler failures were fixed across
lattice tests, proc-macro parsing, examples, and doctests. Clippy was made to
pass across all targets by tightening APIs, deriving defaults, documenting
public ODRL fields, and applying simplifications.

The audit integration test was stabilized with a global capture subscriber for
the test binary. That avoids a racy thread-local subscriber and makes the audit
story more credible.

Python smoke tests were added around `typesec check`, giving non-Rust agent
wrappers a low-friction test path.

The company graph examples were added to show Typesec at an application
boundary, not just inside small unit tests. The Rust version proves the typed
capability story with Grust. The Python version proves that the CLI can gate
side-effecting tools in a LangChain-like shape.

The provider integration layer was added to show how Typesec fits under
OAuth-based systems instead of replacing them. `JwtAuthenticator`,
`JwtClaimsEngine`, `WorkOsFgaEngine`, and `ArcadeToolAuthEngine` all feed the
same `PolicyEngine` boundary. `ProtectedTool` then demonstrates the local last
mile: provider authorization is not merely observed; it becomes a typed
capability required by the handler.

The new comparison document,
`docs/typesec-and-auth-frameworks.md`, explains the strategic position:
WorkOS handles enterprise identity and resource authorization, Arcade handles
agent-oriented SaaS tool authorization, and Typesec makes the resulting local
authority impossible to forget at the call site.

The Grust dependency was bumped to the 0.12 line (codename Lobster). Grust is
published on crates.io, and the workspace pins each Grust crate with both a
`version` and a local `path` (`../grust`): a checkout with a sibling Grust
working copy builds against it, while the published `version` resolves for
crates.io builds and when Typesec itself is published — see the Workspace Tour.

A security review pass then hardened the runtime half of the system to match
what the type-level half advertises. `SecureValue` stopped deriving `Debug`
and `PartialEq`, so protected data cannot leak through logging or serve as an
equality oracle. Capabilities became instance-bound at every consumption site:
`reveal`, `declassify`, and `execute` compare the capability's resource id and
subject against the value or agent actually in hand. The typestate transition
gained a real trust root through the `Authenticator` trait, with the
unverified path renamed to say what it is. The demo DID cryptography moved
behind a `demo-crypto` feature, replaced in production by an Ed25519 key store
with X25519 agreement and ChaCha20-Poly1305 sealing. Capabilities became
short-lived leases.

A follow-up pass finished the remaining items. Capabilities gained
configurable TTLs through `MintOptions` and mid-lease revocation through
`RevocationEpoch`. Bearer secrets moved into the `Token` newtype, which
redacts itself from `Debug` the same way `SecureValue` does. The async agent
now awaits the async policy surface; synchronous engines keep the default
adapter, and I/O-bound engines can override it to avoid blocking the executor.
The unmaintained `serde_yaml` dependency was replaced by the API-compatible
`serde_norway` fork via a package rename, and
`thiserror` moved to major version 2.

Marciana then carried the same impossible-to-forget authorization pattern into
durable agent memory. The work added a separately versioned crate and
conformance contract rather than embedding one preferred database in
`typesec-core`: the vault owns capability, label, purpose, quarantine, and
forgetting semantics; Grust and QueryGraph own durable graph storage and
retrieval; qg-rust owns the authenticated service edge; and qg-python owns the
agent-facing capability objects. The end-to-end proof now survives a service
restart and denies a differently authorized subject without exposing signing
material to model context.

## Rialto (0.9.0)

The Rialto release — the first of a Venetian-landmark release line — is a
workspace-wide pass for human reviewability and a round of security and
correctness hardening. Every Rust source file was brought under roughly four
hundred lines: the 2,635-line DID module became an eleven-file `did/` directory,
the policy engine, combinators, secure values, and the graph-policy engine were
split along their natural seams, and every unit-test module moved into its own
file. Duplicated logic was consolidated — eight combinator strategy functions
became one accumulator, four role-inheritance traversals became one walker, and
the WorkOS and Arcade providers now share a single HTTP shell.

On the security side, DID envelopes now sign the `kid` and `nonce`, the gateway
rejects replays and implausibly future-dated envelopes, the negotiated payload
cap is enforced, and the encrypted payload is bound to its envelope identity as
ChaCha20-Poly1305 associated data. The ODRL audit trail was completed: a rule
that matches but fails a constraint now emits a `ConstraintFailed` event instead
of vanishing, and every matched permission is recorded. The CLI `run` command
now reflects its decision in the exit code, and a GitHub Actions pipeline runs
formatting, clippy, tests, and a benchmark smoke step on every change.

## Murano (0.10.0)

The Murano release — the second Venetian landmark in the line — tracks the
Grust **0.11.0 (Crab)** dependency. The upgrade is source-compatible: the
workspace builds and the full test suite passes with no changes to the typesec
crates, so Murano is a dependency-tracking and version-bump release. The
codename pool and the release-cutting checklist now live in `RELEASES.md`.

## Burano (0.11.0)

The Burano release — the third Venetian landmark — is a workspace-wide
quality, DRY, and test-coverage pass (the codebase was already free of
monolithic files), adding roughly forty tests. Glob matching, previously
reimplemented three times across the RBAC, graph, and ODRL engines with subtly
different wildcard semantics, was unified into a single
`typesec_core::glob::GlobPattern`; ODRL now compiles each rule's target once at
load rather than on every check. This carries one **behavior change**: a single
`*` in a subject, resource, or target pattern no longer crosses `/` separators,
so `reports/*` grants `reports/q1` but not `reports/2024/q1` (use `reports/**`)
— the safer authorization default, and the semantics the documentation already
described. The graph engine now cross-checks every loaded policy graph against
the declarative company schema using Grust 0.11's `GraphSchema::validate_graph`,
so the schema and the graph can no longer silently drift. JWT verification was
hardened to never seed its validator from the token's own `alg` header, and the
public error types (`CapabilityError`, `AgentError`, `TaskError`) are now
nameable by callers.

## Torcello (0.12.0)

Torcello made Typesec an interoperability layer for agent tools. The
deny-by-default guard normalizes OpenAI, Anthropic, LangChain, Pydantic AI, and
MCP calls; the CLI adds MCP and streaming-proxy gateways; signed decision
receipts, JSON-Schema arguments, OpenTelemetry audit spans, policy-aware tool
listing, replayable decision logs, `#[typesec_tool]`, lease attenuation, and
conversation typestate carry the same authority contract across Rust, Python,
and WASM. Torcello also moves the graph substrate to Grust **0.12.0, Lobster**.

## Cannaregio (1.1.0)

An optional Vox selector runs inside the OxCaml vault for text
and entity queries. The agent example checks a visible prefix
before and after adding a hidden match. Vermod can compare the
existing Lean proofs with Rattle and Vox on all 52 decisions.
The ordinary Rust and OxCaml builds keep their native tables.

## Spinoza (1.0.0)

The Rust and OxCaml vaults now share two Verified Modules. Their Lean
contracts specify label ordering, joins, record eligibility and disclosure.
Vermod checks the proofs and generates both implementations. The host
still selects the clearance and supplies the facts about each record.
For example, a content search suppresses an over-clearance match before
applying the result limit. A space scan can return a redacted stub.

The Python package loads the OxCaml runtime with ctypes. The OxCaml CLI
and libraries are packaged together for opam. The Rust workspace uses
Rust 1.100.1 and the Grust 0.24.1 registry releases.

## Dorsoduro (0.14.0)

Dorsoduro is the alignment release. It moves the graph substrate to Grust
**0.13.0, Prawn** — the first Grust line in which every publishable crate ships
in lockstep — and it folds in the performance work that landed after Lido:
accelerated SHA-256 in the DID envelope path, pruned replay-claim validation,
one-pass cognition proposal identity checks, a keyword index for selective
memory queries, bounded top-k ranking, and Criterion coverage for each hot
path. Semantic decisions (publication, consumption, field access, metric
execution, semantic queries, AI-context access) now carry a closed vocabulary
and signed, immutable-model-bound receipts, which is what LakeCat's Apache Ossie
publication path consumes.

The dependency posture also changes: Typesec no longer declares `path`
dependencies on a sibling Grust checkout. Registry versions are the only build
input, so the release proof is reproducible from crates.io alone.

## Lido (0.13.0)

Lido is the Marciana release. It adds `typesec-memory` as workspace member
eleven and treats memory as an ordinary governed resource with separate read,
write, and delete capabilities. The shipped v1 includes clearance-typed recall,
redacted hits, guarded reveal through `Sensitive`, sealed `Secret` content,
purpose and retention policy, provenance quarantine, bi-temporal supersession,
audited forgetting, transactional consolidation, guarded memory tools,
Python/WASM/MCP surfaces, Grust reference storage, semantic-index and cognition
traits, and a shared conformance suite.

The coordinated QueryGraph proof adds persistent Turso/Grust storage,
identity-bound qg-rust routes, and Pydantic AI credentials plus memory across a
real restart. Lido does not relabel that proof as a hosted product: durable ids,
cross-replica replay, persistent ANN, assertion-level lineage, mandatory
declassification promotion, distributed cognition, and hosted multi-tenant
operations remain post-v1 work.

# Design Tradeoffs

Typesec deliberately separates runtime policy from compile-time proof. This is a
tradeoff.

Putting all policy in types would be too rigid. Real policies come from YAML,
databases, admin consoles, customer configuration, and external governance
systems. They change without recompiling the application.

Leaving all policy at runtime is too easy to bypass. A forgotten guard can
become a production vulnerability.

Typesec's compromise is:

```text
runtime policy decides
typed capability proves the decision happened
protected APIs require the proof
```

Another tradeoff is that capabilities prove a decision at mint time. They now
carry a short lease, and capabilities minted with a `RevocationEpoch` can be
invalidated immediately when governance changes — `revoke_all()` kills every
outstanding proof minted before the bump. Capabilities can also be bound to a
`CapabilityRevocationList` for exact single-proof revocation. What remains
unmodeled is
*distributed* revocation: the epoch is an in-process counter, so a fleet of
agents sharing one policy service still needs a propagation story (a shared CRL,
a policy-version claim, a shared epoch service, or capability re-validation
against the engine) before revocation is truly global.

The CLI is one of two Python boundaries, and choosing between them is a
pragmatic tradeoff. Rust code gets the strongest type-level story. Python code
can either shell out to `typesec check --json` (a subprocess oracle: weaker, but
trivial to sandbox, inspect, and test) or link the in-process `typesec-python`
PyO3 extension (`typesec_native`), which is a built workspace crate, not a
hypothetical — see the Macros/CLI and Python example sections.

The Grust integration also records a naming tradeoff. The package is named
`grust-graph`, but it exposes the facade library as `grust`, so examples can keep
the natural `use grust::prelude::*` shape.

The graph-policy example now uses two validation boundaries. Zod validates
author-facing YAML and JSON before the policy graph is built. Grust's
`GraphSchema` validates backend writes through `put_typed_graph`, so the same
`Agent`, `Role`, `Employee`, `HAS_ROLE`, and `REPORTS_TO` model protects both
policy loading and graph persistence.

The OAuth provider integration records a different tradeoff. Typesec should not
be a token vault, a hosted IdP, or a full MCP runtime. The integration crate
therefore uses small provider-specific policy engines and injectable HTTP
clients. That keeps provider decisions at the edge while preserving the core
invariant: only an allow through `PolicyEngine` can mint the capability that
local code requires.

The new `SecureValue` API is another compromise. It brings information-flow
style labeled data into the Rust workspace without pretending to be a full
language-level IFC system. The type-level `Join` lattice is intentionally small
and sealed. That keeps the model reviewable, while still giving examples a real
opaque value that can be transformed before explicit reveal or declassification.

# Roadmap

Lido closes the Marciana v1 milestone rather than moving it forward as an
ever-receding roadmap item. The non-regression rules remain: every backend
still goes through the vault, every optimization returns candidate ids rather
than content, every cognitive worker returns an inert proposal, and no hosted
layer weakens capability, purpose, clearance, quarantine, or deletion
semantics.

## Marciana after v1

Marciana is now an accepted standalone project in the QueryGraph stack, with
its extraction in progress. That project owns the native `remember`, `recall`,
`improve`, and `forget` product; durable jobs and recovery; memory-specific
Grust, Sail, and LakeCat adapters; wire compatibility; and service operations.
Its design and compatibility registry are the active roadmap.

The local Marciana checkout is initialized, but the history-preserving
`querygraph-memory` transplant and qg-rust switch are not complete. Grust's
generic cognition, live-Sail, job, outbox, and guarded-commit substrate is being
finalized in its owning repository. A local Sail fix for Delta `MERGE` non-null
constraints is not yet a remotely reachable supported pin. These distinctions
prevent an in-progress local stack from being presented as a Marciana release.

TypeSec retains the security protocol: capabilities and current policy gate
every operation; the vault is the only protected-content and mutation
authority; workers emit inert proposals; prepared commits cross a narrow
trusted-store boundary; and response-loss recovery discloses immutable evidence
without becoming mutation authority. New Marciana capabilities that belong to
this trust kernel are implemented and verified here, then consumed through a
released version or exact compatible revision. Cognee remains design
inspiration only, not a runtime, store, adapter, or API compatibility target.

## Broader TypeSec work

Outside memory, the same direction continues: propagate revocation across a
fleet instead of relying on an in-process epoch; version the machine-readable
decision schema; compile generated policy types into ordinary downstream
examples; deepen DID rotation, resolver, DIDComm/JWE or HPKE, and KMS/HSM
support; and add opt-in live provider smoke tests while retaining deterministic
mocked CI. Those changes should remain in their owning crates rather than
turning `typesec-core` into a provider, database, or transport framework.

# Conclusion

Typesec is a small system with a sharp idea: authorization should not only be a
runtime answer. For agentic AI systems, authorization should also leave a typed
trace in the program. If a function can write, read sensitive data, train a
model, or exfiltrate content, that power should be visible in the function's
inputs.

The repository now contains the first coherent version of that idea:

```text
typed capabilities
opaque secure values
sealed permissions
resource abstractions
typestate authentication
RBAC policy evaluation
ODRL contextual policy and prohibitions
policy combinators
async secure agents
OAuth/OIDC provider integrations
WorkOS FGA and Arcade-style tool auth engines
DID-wrapped encrypted prompt handling
CLI policy checks
Rust examples
Python tool-gating example
Grust/Sail graph integration
capability-secured Marciana memory spaces
clearance-typed recall and redacted hits
purpose, retention, quarantine, and audited forgetting
transactional temporal memory on the Grust boundary
guarded memory tools across Rust, Python, WASM, MCP, and Pydantic AI
identity-bound durable QueryGraph memory proof
tests and documentation
```

The design is not finished, but its boundaries are now concrete. TypeSec owns
the law: typed authority, labels, purpose, quarantine, and evidence. Grust owns
generic graph and guarded-commit persistence, Sail owns distributed compute,
and LakeCat owns governed source proof. Marciana owns the memory product,
cognition, and memory-specific adapters. QueryGraph consumes Marciana; qg-rust
is the current authenticated edge pending router extraction. Agent frameworks
receive ergonomic capabilities without receiving private identity material or
a bypass around the vault.

That is the arc from Torcello to Lido. Torcello made authorization impossible to
forget when an agent calls a tool. Lido applies the same rule to what the agent
remembers after the tool call is over. Remembering is useful; governed memory is
infrastructure.
