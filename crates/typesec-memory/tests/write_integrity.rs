//! Regressions: a consolidation summary keeps its sources' restrictions
//! (quarantine, purposes, retention), invalidation history is never
//! rewritten, and `forget` never reports a failed erasure as success.

use chrono::{Duration, Utc};
use typesec_core::policy::{MintOptions, mint_capability_for_id};
use typesec_core::{CanDelete, CanWrite, Capability};
use typesec_memory::store::{MemoryStore, StoreError, StoreQuery};
use typesec_memory::{
    ConsolidationPlan, ConsolidationStep, ForgetSelector, InMemoryStore, MemoryContent,
    MemoryDraft, MemoryError, MemoryId, MemoryKind, MemorySpace, MemoryVault, Provenance, Resource,
    StoredRecord,
};

const POLICY: &str = r#"
roles:
  - name: keeper
    permissions: [read, write, delete]
    resources: ["memory/**"]
assignments:
  - subject: "agent:keeper"
    roles: [keeper]
"#;

fn setup() -> (
    MemoryVault<InMemoryStore>,
    MemorySpace,
    Capability<CanWrite, MemorySpace>,
) {
    let space = MemorySpace::new("user:alice", "notes");
    let engine = typesec_rbac::RbacEngine::from_yaml(POLICY).unwrap();
    let write = mint_capability_for_id(
        &engine,
        "agent:keeper",
        space.resource_id(),
        &MintOptions::default(),
    )
    .unwrap();
    (MemoryVault::new(InMemoryStore::new()), space, write)
}

fn draft(text: &str, provenance: Provenance) -> MemoryDraft {
    MemoryDraft::new(MemoryKind::Semantic, MemoryContent::text(text), provenance)
}

fn summarize(superseded: Vec<MemoryId>) -> ConsolidationPlan {
    ConsolidationPlan::new().then(ConsolidationStep::Supersede {
        superseded,
        replacement: draft("summary", Provenance::Operator),
    })
}

#[test]
fn summary_inherits_quarantine_purposes_and_retention() {
    let (vault, space, write) = setup();
    let soon = Utc::now() + Duration::days(1);
    let a = vault
        .remember(&space, &write, draft("untrusted", Provenance::ModelText))
        .unwrap();
    let b = vault
        .remember(
            &space,
            &write,
            draft("support note", Provenance::Operator)
                .for_purposes(["support", "billing"])
                .expires_at(soon),
        )
        .unwrap();
    let c = vault
        .remember(
            &space,
            &write,
            draft("billing note", Provenance::Operator).for_purposes(["billing"]),
        )
        .unwrap();

    let report = vault
        .consolidate(&space, &write, summarize(vec![a, b, c]))
        .unwrap();
    let summary = vault.store().get(&report.created[0]).unwrap().unwrap();
    assert!(
        summary.quarantined,
        "summary of quarantined text is quarantined"
    );
    assert_eq!(summary.purposes, ["billing"]);
    assert_eq!(summary.expires_at, Some(soon));
}

#[test]
fn disjoint_source_purposes_are_refused() {
    let (vault, space, write) = setup();
    let a = vault
        .remember(
            &space,
            &write,
            draft("a", Provenance::Operator).for_purposes(["support"]),
        )
        .unwrap();
    let b = vault
        .remember(
            &space,
            &write,
            draft("b", Provenance::Operator).for_purposes(["analytics"]),
        )
        .unwrap();
    assert!(matches!(
        vault.consolidate(&space, &write, summarize(vec![a, b])),
        Err(MemoryError::DisjointSourcePurposes)
    ));
}

#[test]
fn invalidation_history_is_not_rewritten() {
    let (vault, space, write) = setup();
    let id = vault
        .remember(&space, &write, draft("fact", Provenance::Operator))
        .unwrap();
    vault
        .consolidate(
            &space,
            &write,
            ConsolidationPlan::new().then(ConsolidationStep::Invalidate {
                ids: vec![id.clone()],
            }),
        )
        .unwrap();
    let first = vault.store().get(&id).unwrap().unwrap().invalid_at;
    assert!(first.is_some());

    for plan in [
        ConsolidationPlan::new().then(ConsolidationStep::Invalidate {
            ids: vec![id.clone()],
        }),
        summarize(vec![id.clone()]),
    ] {
        assert!(matches!(
            vault.consolidate(&space, &write, plan),
            Err(MemoryError::AlreadyInvalidated(_))
        ));
    }
    // The store itself also keeps the first timestamp.
    vault
        .store()
        .invalidate(&id, Utc::now() + Duration::days(9))
        .unwrap();
    assert_eq!(vault.store().get(&id).unwrap().unwrap().invalid_at, first);
}

/// A backend that is down.
struct DownStore;

impl MemoryStore for DownStore {
    fn put(&self, _: StoredRecord) -> Result<(), StoreError> {
        Err(StoreError::Backend("down".into()))
    }
    fn get(&self, _: &MemoryId) -> Result<Option<StoredRecord>, StoreError> {
        Err(StoreError::Backend("down".into()))
    }
    fn query(&self, _: &StoreQuery) -> Result<Vec<StoredRecord>, StoreError> {
        Err(StoreError::Backend("down".into()))
    }
    fn invalidate(&self, _: &MemoryId, _: chrono::DateTime<Utc>) -> Result<(), StoreError> {
        Err(StoreError::Backend("down".into()))
    }
    fn tombstone(&self, _: &MemoryId) -> Result<bool, StoreError> {
        Err(StoreError::Backend("down".into()))
    }
}

#[test]
fn forget_reports_store_failures() {
    let space = MemorySpace::new("user:alice", "notes");
    let engine = typesec_rbac::RbacEngine::from_yaml(POLICY).unwrap();
    let delete: Capability<CanDelete, _> = mint_capability_for_id(
        &engine,
        "agent:keeper",
        space.resource_id(),
        &MintOptions::default(),
    )
    .unwrap();
    let vault = MemoryVault::new(DownStore);
    let result = vault.forget(
        &space,
        &delete,
        ForgetSelector::Ids(vec![MemoryId::from_string("mem-1")]),
    );
    assert!(matches!(result, Err(MemoryError::Store(_))), "{result:?}");
}
