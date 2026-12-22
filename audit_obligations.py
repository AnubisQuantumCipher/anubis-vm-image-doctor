"""Optional separate evidence audit. Not part of building or running the app."""
import json
from pathlib import Path
import subprocess
import sys
from proof_gate import COMPONENTS, validate

if len(sys.argv)!=2:
    raise SystemExit("Usage: python3 audit_obligations.py /absolute/path/to/z3")
root=Path(__file__).resolve().parent
ev=root/"evidence"
lock=json.loads((root/"proof-lock.json").read_text())
for stem in COMPONENTS:
    count=validate(stem,root,ev,lock)
    for row in json.loads((ev/f"{stem}-solver.json").read_text()):
        lines=row["smt"].splitlines()
        if lines[-2:]!=["(check-sat)","(get-model)"] or not lines[-3].startswith("(assert (not "):
            raise SystemExit(f"Unexpected formula layout: {stem}")
        formula="\n".join(lines[:-3]+["(push 1)","(check-sat)","(pop 1)",lines[-3],"(check-sat)",""])
        result=subprocess.run([sys.argv[1],"-in"],input=formula,text=True,
                              capture_output=True,check=True,timeout=10)
        if result.stdout.splitlines()!=["sat","unsat"] or result.stderr:
            raise SystemExit(f"Audit disagreed for {stem}: {result.stdout} {result.stderr}")
    print(f"{stem}: {count} satisfiable premises and unsatisfiable counterexample queries")
