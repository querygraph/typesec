//! Differential conformance against the Lean model in `proofs/lean`.
//!
//! The Lean development proves properties of a *model* of the combinators and
//! the permission lattice. These tests replay the model's golden output
//! (`lake exe conformance`, committed under `proofs/lean/golden/`) against the
//! real implementation, so a divergence between the proven model and the Rust
//! code fails CI instead of silently voiding the proofs.

use std::sync::Arc;

use serde_json::Value;
use typesec_core::combinator::{CombineStrategy, PolicyEngineBuilder};
use typesec_core::lattice::implication_pairs;
use typesec_core::policy::{PolicyEngine, PolicyResult};
use typesec_core::{Permission, ResourceId, SubjectId, permissions::*};

const COMBINATORS: &str = include_str!("../../../proofs/lean/golden/combinators.jsonl");
const LATTICE: &str = include_str!("../../../proofs/lean/golden/lattice.jsonl");

/// An engine that always returns the same verdict.
struct Fixed(PolicyResult);

impl PolicyEngine for Fixed {
    fn check(&self, _: &SubjectId, _: &str, _: &ResourceId) -> PolicyResult {
        self.0.clone()
    }
}

fn decision(v: &Value) -> PolicyResult {
    let reason = || v["reason"].as_str().unwrap().to_owned();
    match v["kind"].as_str().unwrap() {
        "allow" => PolicyResult::Allow,
        "deny" => PolicyResult::Deny(reason()),
        // Input delegations carry their reason as "engine: reason".
        "delegate" => {
            let text = reason();
            let (_, why) = text.split_once(": ").unwrap();
            PolicyResult::delegate("engine", why.to_owned())
        }
        other => panic!("unknown kind {other}"),
    }
}

/// Compare on kind and the reason text the model tracks (the `Display` form
/// for delegations).
fn render(r: &PolicyResult) -> (String, Option<String>) {
    match r {
        PolicyResult::Allow => ("allow".into(), None),
        PolicyResult::Deny(reason) => ("deny".into(), Some(reason.clone())),
        PolicyResult::Delegate(reason) => ("delegate".into(), Some(reason.to_string())),
        _ => ("unknown".into(), None),
    }
}

fn strategy(name: &str) -> CombineStrategy {
    match name {
        "AllowIfAll" => CombineStrategy::AllowIfAll,
        "AllowIfAny" => CombineStrategy::AllowIfAny,
        "DenyOverrides" => CombineStrategy::DenyOverrides,
        "PriorityOrder" => CombineStrategy::PriorityOrder,
        other => panic!("unknown strategy {other}"),
    }
}

#[test]
fn combinators_match_lean_model() {
    let subject = SubjectId::from("s");
    let resource = ResourceId::from("r");
    let mut cases = 0;
    for line in COMBINATORS.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let mut builder =
            PolicyEngineBuilder::new().strategy(strategy(case["strategy"].as_str().unwrap()));
        for input in case["inputs"].as_array().unwrap() {
            builder = builder.add_engine(Arc::new(Fixed(decision(input))));
        }
        let engine = builder.build();
        let expected = &case["output"];
        let expected = (
            expected["kind"].as_str().unwrap().to_owned(),
            expected["reason"].as_str().map(str::to_owned),
        );
        for actual in [
            engine.check(&subject, "read", &resource),
            futures::executor::block_on(engine.check_with_context_async(
                &subject,
                "read",
                &resource,
                &Default::default(),
            )),
        ] {
            assert_eq!(render(&actual), expected, "case {line}");
        }
        cases += 1;
    }
    assert_eq!(cases, 1364, "golden file is incomplete");
}

#[test]
fn lattice_matches_lean_model() {
    let mut names = Vec::new();
    let mut edges = Vec::new();
    for line in LATTICE.lines() {
        let v: Value = serde_json::from_str(line).unwrap();
        if let Some(name) = v["permission"].as_str() {
            names.push(name.to_owned());
        } else {
            edges.push((
                v["higher"].as_str().unwrap().to_owned(),
                v["lower"].as_str().unwrap().to_owned(),
            ));
        }
    }
    let rust_names: Vec<String> = [
        CanRead::name(),
        CanWrite::name(),
        CanDelete::name(),
        CanExecute::name(),
        CanDelegate::name(),
        CanReadInternal::name(),
        CanReadSensitive::name(),
        CanReadSecret::name(),
        CanWriteSensitive::name(),
        CanDeclassify::name(),
        AiCanInfer::name(),
        AiCanTrain::name(),
        AiCanExfiltrate::name(),
    ]
    .map(str::to_owned)
    .to_vec();
    assert_eq!(rust_names, names);
    let rust_edges: Vec<(String, String)> = implication_pairs()
        .map(|(h, l)| (h.to_owned(), l.to_owned()))
        .collect();
    assert_eq!(rust_edges, edges);
}
