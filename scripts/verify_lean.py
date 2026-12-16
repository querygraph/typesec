#!/usr/bin/env python3
"""Check TypeSec's compiled permission and label tables and replay the proofs."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / "proofs/lean"
SLEAN_TAG = "v4.36.0-slean.1.5.0"
SLEAN_REV = "39aa860554a307b9e7ff6fbfa47a20276d771ef7"


def run(*command, cwd=ROOT, **kwargs):
    print("+", *command, flush=True)
    subprocess.run(command, check=True, cwd=cwd, **kwargs)


def slean():
    """Build just the Rust kernel using TypeSec's pinned toolchain."""
    if checker := os.environ.get("SLEAN_KCHECK"):
        return checker
    src = ROOT / "target/slean-src"
    if not src.exists():
        run("git", "clone", "--depth", "1", "--branch", SLEAN_TAG,
            "https://github.com/vjeux/slean.git", src)
    rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=src, text=True)
    if rev.strip() != SLEAN_REV:
        raise SystemExit(f"{src} must be at {SLEAN_REV} ({SLEAN_TAG})")
    run("git", "diff", "--exit-code", "HEAD", cwd=src)
    # Run from ROOT so rustup selects our pin even though slean tracks stable.
    run("cargo", "build", "--locked", "-p", "slean-kcheck",
        "--manifest-path", src / "Cargo.toml", "--target-dir", src / "target")
    return src / "target/debug/slean-kcheck"


def verify(work, oxcaml):
    probe = work / "surface.json"
    env = dict(os.environ, TYPESEC_PROBE=str(probe))
    if oxcaml:
        checker = os.environ.get("LEANOX", "leanox")
        if not shutil.which(checker):
            raise SystemExit("Set LEANOX to the LeanOx checker executable")
        with probe.open("wb") as out:
            run("opam", "exec", "--switch=5.4.0+ox", "--", "dune", "exec",
                "proofs/surface.exe", cwd=ROOT / "oxcaml", stdout=out)
    else:
        checker = slean()
        run("cargo", "test", "-p", "typesec-core", "--lib", "--", "--ignored",
            "--exact", "secure_value::label::lean::export", env=env)

    # The observation depends on external data. Always elaborate it in a fresh
    # directory. Only the ordinary proof library may use Lake's build cache.
    run("lake", "build", "TypesecProofs", cwd=LEAN)
    run("lake", "env", "lean", "-o", work / "Observed.olean", "Observed.lean",
        cwd=LEAN, env=env)
    export = work / "proofs.ndjson"
    try:
        with export.open("wb") as out:
            run("lake", "env", "lean", "--run", "Export.lean", work, cwd=LEAN, stdout=out)
    except subprocess.CalledProcessError:
        # Lean sends elaboration errors to the same stream as the export.
        with export.open() as log:
            print(log.read(2000))
        raise
    run(checker, "check", export)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oxcaml", action="store_true",
                        help="check OxCaml with LeanOx instead of Rust with slean")
    args = parser.parse_args()
    if not shutil.which("lake"):
        os.environ["PATH"] += os.pathsep + str(Path.home() / ".elan/bin")
    try:
        with tempfile.TemporaryDirectory(prefix="typesec-") as directory:
            verify(Path(directory).resolve(), args.oxcaml)
    except subprocess.CalledProcessError as err:
        raise SystemExit(err.returncode) from err
