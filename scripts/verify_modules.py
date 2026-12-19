#!/usr/bin/env python3
"""Check TypeSec's two memory tables through one or both Vermod prover pairs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "proofs/vermod"
REV = "9484a5e5cf72d64d06bd55fc7036d9dcd5ccc104"
VOX = "7cca2ec563f3c54c6591aac16958098dcade1ff2"
LEANOX = "58f7c4283a417af584f0726be14c4af596cbbfee"
RUST = ROOT / "crates/typesec-memory/src/verified.rs"
OX = ROOT / "oxcaml/memory/verified.ml"
CLIENT = ROOT / "oxcaml/vox/recall.ml"


def run(*args, cwd=ROOT, **kwargs):
    return subprocess.check_output(args, cwd=cwd, text=True, **kwargs)


def checkout(name, revision):
    # Read committed objects only, including when a sibling has edits in flight.
    path = ROOT / "target" / f"{name}-{revision}"
    if not path.exists():
        sibling = Path.home() / "src" / name
        origin = f"https://github.com/querygraph/{name}.git"
        if (sibling / ".git").exists() and not subprocess.call(
            ["git", "cat-file", "-e", f"{revision}^{{commit}}"], cwd=sibling,
            stderr=subprocess.DEVNULL,
        ):
            origin = sibling
        run("git", "clone", "--no-checkout", origin, path)
        run("git", "checkout", "--detach", revision, cwd=path)
    if run("git", "rev-parse", "HEAD", cwd=path).strip() != revision or run(
        "git", "status", "--porcelain", cwd=path
    ):
        raise SystemExit(f"Expected a clean {name} checkout at {revision} in {path}")
    return path


def observe_lean(vm, work):
    leanox = checkout("leanox", LEANOX)
    subprocess.run(["make", "bridge", f"LEANOX={leanox}"], cwd=vm, check=True)
    os.environ["VERMOD_BRIDGE"] = str(vm / "_build/vermod-export")
    build = run("cargo", "build", "--locked", "--manifest-path", vm / "Cargo.toml",
                "-p", "vermod", "-p", "vermod-build", "--message-format=json-render-diagnostics")
    artifacts = [item for item in map(json.loads, build.splitlines())
                 if item["reason"] == "compiler-artifact"]
    libraries = [Path(f) for item in artifacts for f in item["filenames"] if f.endswith(".rlib")]
    runtime = next(f for f in libraries if f.name == "libvermod.rlib")
    search = [f"-Ldependency={d}" for d in sorted({f.parent for f in libraries})]
    cli = next(item["executable"] for item in artifacts if item["target"]["name"] == "vermod" and item["executable"])
    for module in ("Labels", "Visibility"):
        request = json.loads((SOURCE / (module + ".json")).read_text())
        if request["policy"] != {"noAxioms": True, "allow": []}:
            raise SystemExit(f"{module} must remain axiom-free")
        out = work / module
        print(run(cli, "build", module + ".json", "--root", SOURCE, "--backend", "both",
                  "--out", out, cwd=SOURCE), end="")
        for ext in ("rs", "ml", "mli"):
            shutil.copyfile(out / ("verified." + ext), work / (module.lower() + "." + ext))
    for ext in ("rs", "ml"):
        shutil.copyfile(SOURCE / ("observe." + ext), work / ("observe." + ext))
    run("rustc", "--edition=2024", work / "observe.rs", "--extern", f"vermod={runtime}",
        *search, "-o", work / "rust")
    run("opam", "exec", "--switch=5.4.0+ox", "--", "ocamlfind", "ocamlopt", "-package",
        "zarith", "-linkpkg", "labels.mli", "labels.ml", "visibility.mli", "visibility.ml",
        "observe.ml", "-o", "ox", cwd=work)
    rust = run(work / "rust").splitlines()
    ox = run(work / "ox").splitlines()
    if rust != ox or len(rust) != 52:
        raise SystemExit(f"Unexpected Vermod observations\nRust {rust}\nOxCaml {ox}")
    return rust


def observe_antt(vm):
    vox = checkout("vox", VOX)
    out = ROOT / "target/vermod-vox"
    # The driver checks the real caller, both checked-in tables and the
    # pinned request. It publishes the report only after both proofs pass.
    env = dict(os.environ, PATH=os.pathsep.join((str(vox / "aurox"), os.environ["PATH"])))
    subprocess.run([vm / "bridge/vermod-antt", "build", "--client", CLIENT, "--rust", RUST,
                    "--oxcaml", OX, "--out", out], env=env, cwd=ROOT, check=True)
    folder = out.resolve(strict=True)
    report = json.loads((folder / "report.json").read_bytes())
    observations = (folder / "observations.txt").read_bytes()
    if (report["schema"] != "vermod.memory.report.1" or report["rows"] != 52
            or report["artifacts"]["observations.txt"] != hashlib.sha256(observations).hexdigest()
            or report["vox"]["sources"]["recall.ml"] != hashlib.sha256(CLIENT.read_bytes()).hexdigest()
            or report["request"] != json.loads((vm / "antt/memory/request.json").read_bytes())):
        raise SystemExit("The Vermod report does not match the TypeSec client or policy")
    for path in RUST, OX:
        if (folder / path.name).read_bytes() != path.read_bytes():
            raise SystemExit(f"TypeSec source changed during verification: {path}")
    print("Rattle and Vox checked the memory policy and ordered search. See target/vermod-vox/report.json.")
    return observations.decode().splitlines()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair", choices=("lean", "rattle-vox", "both"), default="lean",
                        help="slean and LeanOx (default), Rattle and Vox, or compare all four")
    parser.add_argument("--write", action="store_true", help="refresh the modules from the Lean pair")
    args = parser.parse_args()
    if args.write and args.pair != "lean":
        parser.error("--write is only available with --pair lean")
    vm = checkout("vermod", REV)
    lean = None
    if args.pair != "rattle-vox":
        with tempfile.TemporaryDirectory() as tmp:
            lean = observe_lean(vm, Path(tmp).resolve())
        render = runpy.run_path(str(vm / "antt/tables.py"))["render"]
        files = render(lean)
        for path in RUST, OX:
            expected = files[path.name].encode()
            if args.write:
                path.write_bytes(expected)
            elif not path.exists() or path.read_bytes() != expected:
                raise SystemExit(f"Stale {path}. Run scripts/verify_modules.py --write")
        print("slean and LeanOx checked both memory modules.")
    if args.pair != "lean":
        rows = observe_antt(vm)
        if lean is not None and rows != lean:
            raise SystemExit("Different observations from the Lean and AnTT pairs")
    print("All selected backends agree on 52 memory decisions.")


if __name__ == "__main__":
    main()
