//! One `CanDeclassify` capability cannot lower a `Secret` to public:
//! `declassify` is not defined for `Secret` (see `declassify_secret`).
use typesec_core::{CanDeclassify, Capability, GenericResource, Secret, SecureValue};

fn release(
    value: SecureValue<Secret, String, GenericResource>,
    cap: &Capability<CanDeclassify, GenericResource>,
) {
    let _ = value.declassify(cap);
}

fn main() {}
