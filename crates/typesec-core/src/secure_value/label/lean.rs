//! Export the type checker's answers, including *absent* impls. Reading the
//! runtime tables would miss a handwritten impl outside the usual macros.

use super::*;
use crate::{Implies, Permission, permissions::*};
use serde_json::json;

// With a concrete type the inherent constant wins exactly when its bound
// holds. Otherwise Rust resolves the trait constant. Do not move the lookup
// into a generic function (it would only see that function's bounds).
struct Pair<P, Q>(std::marker::PhantomData<(P, Q)>);
trait Fallback {
    const IMPLIES: bool = false;
    const REVEALS: bool = false;
}
impl<P, Q> Fallback for Pair<P, Q> {}
impl<P: Implies<Q>, Q: Permission> Pair<P, Q> {
    const IMPLIES: bool = true;
}
impl<P: Reveals<L>, L: PrivacyLevel> Pair<P, L> {
    const REVEALS: bool = true;
}

// Expand rows and columns independently to cover each Cartesian product.
macro_rules! permission_columns {
    ($($p:ty),*) => {
        macro_rules! implies {
            ($higher:ty) => { [$(Pair::<$higher, $p>::IMPLIES),*] };
        }
        macro_rules! reveal_row {
            ($label:ty) => { [$(Pair::<$p, $label>::REVEALS),*] };
        }
    };
}
with_permissions!(permission_columns);

macro_rules! label_columns {
    ($($l:ty),*) => {
        macro_rules! joins {
            ($left:ty) => { [$(<<$left as Join<$l>>::Output as PrivacyLevel>::name()),*] };
        }
    };
}
with_labels!(label_columns);

#[test]
#[ignore = "run by scripts/verify_lean.py with a fresh output path"]
fn export() {
    macro_rules! permissions {
        ($($p:ty),*) => { ([$(<$p>::name()),*], [$(implies!($p)),*]) };
    }
    macro_rules! labels {
        ($($l:ty),*) => { ([$(<$l>::name()),*], [$(<$l>::read_authority()),*],
                           [$(joins!($l)),*], [$(reveal_row!($l)),*]) };
    }
    let (permissions, implies) = with_permissions!(permissions);
    let (labels, authorities, joins, reveals) = with_labels!(labels);
    let data = json!({
        "permissions": permissions, "implies": implies,
        "labels": labels, "authorities": authorities,
        "joins": joins, "reveals": reveals,
    });
    std::fs::write(std::env::var_os("TYPESEC_PROBE").unwrap(), data.to_string()).unwrap();
}
