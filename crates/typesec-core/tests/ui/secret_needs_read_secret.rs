//! A `Secret` value cannot be revealed with `CanReadSensitive`: only
//! `CanReadSecret` implements `Reveals<Secret>`.
use typesec_core::{CanReadSensitive, Capability, GenericResource, Secret, SecureValue};

fn leak(
    value: SecureValue<Secret, String, GenericResource>,
    cap: &Capability<CanReadSensitive, GenericResource>,
) -> String {
    value.reveal(cap).unwrap()
}

fn main() {}
