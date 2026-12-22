"""Lock exact compiler-emitted proof records, not just obligation counts."""
import hashlib
import json
from pathlib import Path
import re
import sys
from platform_profile import pins

COMPONENTS = ("image_verdict", "gpt_header", "gpt_partitions", "protective_mbr", "assurance_policy")


def digest(data):
    return hashlib.sha256(data).hexdigest()

def obligations(rows):
    locked = {}
    for row in rows:
        if row.get("status") != "PASS" or not row.get("detail","").endswith(
                "(native QF_BV solver; machine-checked bit-blaster)"):
            raise ValueError("obligation missing a native pass")
        name, formula = row.get("name"), row.get("smt")
        if not isinstance(name,str) or not name or not isinstance(formula,str) or not formula:
            raise ValueError("obligation missing its contract association or formula")
        # Canonicalize only newline encoding. Any other change requires review.
        formula_hash = digest(formula.replace("\r\n","\n").encode())
        if formula_hash in locked:
            raise ValueError("duplicate proof formula")
        locked[formula_hash] = name
    return dict(sorted(locked.items()))

def validate(stem, sources, evidence, lock):
    expected = lock["components"][stem]
    if digest((sources / f"{stem}.anb").read_bytes()) != expected["source_sha256"]:
        raise ValueError(f"{stem}: source does not match reviewed obligations")
    rows = json.loads((evidence / f"{stem}-solver.json").read_text())
    actual = obligations(rows)
    if not actual or actual != expected["obligations"]:
        raise ValueError(f"{stem}: missing, unexpected, or reassigned obligation")
    return len(actual)

def main():
    sources, evidence = map(Path, sys.argv[1:])
    lock = json.loads((sources / "proof-lock.json").read_text())
    if lock.get("compiler_sha256") != pins(sources)["compiler_sha256"] or set(lock["components"]) != set(COMPONENTS):
        raise SystemExit("wrong proof lock compiler or component set")
    total = 0
    for stem in COMPONENTS:
        count = validate(stem, sources, evidence, lock)
        total += count
        print(f"{stem}: {count} exact stored native proof records match lock")
    print(f"Total: {total}; stored proof records verified, not a fresh solver execution.")

if __name__ == "__main__":
    main()
