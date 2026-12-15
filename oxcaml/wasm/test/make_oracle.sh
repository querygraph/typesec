#!/bin/sh
# Build the Rust side of differential.py: crates/typesec-wasm/src/{lib,memory}.rs
# with only the wasm-bindgen layer stripped (JsError -> String, *_impl public),
# driven over JSON lines by oracle_main.rs. Prints the oracle's path.
#   make_oracle.sh <work dir>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
out=${1:?work dir}
mkdir -p "$out/src"
for f in lib memory; do
  sed -E '/^use wasm_bindgen::prelude::\*;/d; /#\[wasm_bindgen/d; /^#!\[/d; /^#\[cfg\(test\)\]/,$d;
          s/JsError::new\(&message\)/message/; s/JsError/String/g; s/^mod memory;/pub mod memory;/;
          s/(^|[^a-z_])fn ([a-z_]+_impl)/\1pub fn \2/' "$repo/crates/typesec-wasm/src/$f.rs" > "$out/src/$f.rs"
done
sed -i.bak 's/^mod tests;//' "$out/src/lib.rs" && rm -f "$out/src/lib.rs.bak"
sed 1d "$here/oracle_main.rs" > "$out/src/main.rs"
cat > "$out/Cargo.toml" <<TOML
[package]
name = "wasmoracle"
version = "0.1.0"
edition = "2024"
[[bin]]
name = "oracle"
path = "src/main.rs"
[dependencies]
typesec-core = { path = "$repo/crates/typesec-core" }
typesec-rbac = { path = "$repo/crates/typesec-rbac", default-features = false }
typesec-odrl = { path = "$repo/crates/typesec-odrl" }
typesec-agent = { path = "$repo/crates/typesec-agent" }
typesec-memory = { path = "$repo/crates/typesec-memory", features = ["agent"] }
serde_json = "1"
[workspace]
TOML
[ -f "$repo/Cargo.lock" ] && cp "$repo/Cargo.lock" "$out/"
(cd "$out" && CARGO_TARGET_DIR="$out/target" cargo build -q --release)
echo "$out/target/release/oracle"
