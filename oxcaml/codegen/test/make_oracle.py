#!/usr/bin/env python3
"""Build the throwaway Rust oracle that differential.py compares against:
a crate in DIR whose main is oracle_main.rs, depending on typesec-rbac.

usage: make_oracle.py REPO DIR     (then: cargo build in DIR; binary `oracle`)
Run with the workspace toolchain and your own CARGO_TARGET_DIR.
"""
import os, shutil, subprocess, sys

repo, d = sys.argv[1:3]
os.makedirs(os.path.join(d, "src"), exist_ok=True)
open(os.path.join(d, "Cargo.toml"), "w").write(f"""[package]
name = "oracle"
version = "0.1.0"
edition = "2024"
[workspace]
[dependencies]
typesec-rbac = {{ path = "{repo}/crates/typesec-rbac" }}
grust-graph = {{ version = "0.13.0", features = ["typed-zod-rs", "memory"] }}
serde_json = "1"
tokio = {{ version = "1", features = ["rt", "macros"] }}
""")
shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), "oracle_main.rs"), os.path.join(d, "src/main.rs"))
for f in ("rust-toolchain.toml", "Cargo.lock"):
    shutil.copy(os.path.join(repo, f), os.path.join(d, f))
sys.exit(subprocess.run(["cargo", "build", "-q"], cwd=d).returncode)
