#!/bin/sh
# Differential check of the core/agent port against the Rust crates: build
# the Rust probe (rust_probe/) and the OCaml probe (probe.ml), run both, and
# diff their outputs. Exit 0 iff identical.
#   CARGO_TARGET_DIR  where cargo builds (default: a temp dir)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
oxcaml=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/typesec-core-differential
mkdir -p "$out"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$out/target}
(cd "$here/rust_probe" && cargo build --quiet; rm -f Cargo.lock)
"$CARGO_TARGET_DIR/debug/core_probe" > "$out/rust.txt"
(cd "$oxcaml" && opam exec --switch 5.4.0+ox -- dune build --build-dir _build_core ./coretest/differential/probe.exe)
"$oxcaml/_build_core/default/coretest/differential/probe.exe" > "$out/ocaml.txt"
diff "$out/rust.txt" "$out/ocaml.txt"
echo "identical: $(wc -l < "$out/rust.txt") observable strings"
