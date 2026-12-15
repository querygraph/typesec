"""Differential test of `typesec check` / `typesec validate`: run each case
through two CLI binaries and compare exit code and stdout (stderr carries
logs on the Rust side, so only its "Error:" line is compared).

    python3 cli_differential.py <rust typesec> <oxcaml typesec.exe>
"""

import itertools
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run(binary, args):
    p = subprocess.run([binary, *args], capture_output=True, text=True, env={"RUST_LOG": "off", "PATH": "/usr/bin:/bin"})
    errors = [line for line in p.stderr.splitlines() if line.startswith("Error:")]
    return p.returncode, p.stdout, errors[:1]


def main(rust, ox):
    policies = sorted((ROOT / "policies").glob("*.yaml"))
    extra = {
        "bad.yaml": "roles: 5\n",
        "unknown.yaml": "x: 1\n",
        "cycle.yaml": "roles:\n  - name: a\n    inherits: [a]\nassignments: []\n",
        "badglob.yaml": "roles:\n  - name: a\n    permissions: [read]\n    resources: ['a***']\nassignments:\n  - subject: s\n    roles: [a]\n",
    }
    tmp = Path(tempfile.mkdtemp())
    for name, body in extra.items():
        (tmp / name).write_text(body)
    files = [str(p) for p in policies] + [str(tmp / n) for n in extra] + [str(tmp / "missing.yaml")]
    cases = []
    for f in files:
        cases.append(["validate", "--policy", f])
        cases.append(["validate", "--policy", f, "--format", "rbac"])
    subjects = ["agent:data-pipeline", "agent:summarizer", "agent:executive-chief", "agent:ghost"]
    actions = ["read", "write", "ai:exfiltrate", "read_sensitive"]
    resources = ["reports/q1", "customer-data", "company/acme/org-graph", "employee/private/employee:nia"]
    for f, s, a, r in itertools.product(files, subjects, actions, resources):
        for extra_args in ([], ["--json"], ["--purpose", "analytics", "--json"], ["--format", "odrl"]):
            cases.append(["check", "--policy", f, "--subject", s, "--action", a, "--resource", r, *extra_args])
    diffs = 0
    for args in cases:
        a, b = run(rust, args), run(ox, args)
        if a != b:
            diffs += 1
            print("DIFF", args, "\n  rust:  ", a, "\n  oxcaml:", b)
    print(f"{len(cases)} CLI cases, {diffs} differences")
    return diffs


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1], sys.argv[2]) else 0)
