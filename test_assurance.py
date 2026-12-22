"""Small deterministic fixture and policy checks; safe inputs only."""
from itertools import product
from pathlib import Path
import tempfile
from assurance import advance, combine, decide
from qualification import inventory
from release_spec import MANDATORY, EXECUTABLE, OPTIONAL, required_layout


def require(value, label):
    if not value:
        raise AssertionError(label)


def test_native():
    for a,b in product(range(5),repeat=2):
        expected = 2 if 2 in (a,b) else 1 if a==b==1 else 0
        require(combine(a,b)==expected,(a,b))
    print("PASS all 25 native assurance combinations")
    for values in ((1,0,1,0,1),(1,1,1,3,1),(1,1,1,4,1)):
        require(decide(*values)=="incomplete",values)
    require(decide(1,1,1,1,1)=="passed","full policy")
    require(decide(1,1,1,2,1)=="failed","failed app check")
    for stage in range(10):
        for next_stage in range(10):
            require(advance(stage,next_stage,1)==(next_stage==stage+1),(stage,next_stage))
        if stage<9:
            for state in (0,2,3,4):
                require(not advance(stage,stage+1,state),(stage,state))
    print("PASS native recovery stage gates")


def reject_layout(rows, reason):
    try:
        required_layout(rows)
    except ValueError:
        return
    raise AssertionError(reason)


def test_layout():
    rows=[dict(path=x,mode=0o700 if x in EXECUTABLE else 0o600,bytes=42)
          for x in sorted(MANDATORY)]
    required_layout(rows)
    required_layout(rows+[dict(path=sorted(OPTIONAL)[0],mode=0o600,bytes=42)])
    for offset,_ in enumerate(rows):
        reject_layout(rows[:offset]+rows[offset+1:], "missing file accepted")
    reject_layout(rows+[rows[0]], "duplicate file accepted")
    reject_layout(rows+[dict(path="extra",mode=0o600,bytes=42)], "extra file accepted")
    for row in rows:
        if row["path"] in EXECUTABLE:
            modified=[dict(entry,mode=0o600) if entry==row else entry for entry in rows]
            reject_layout(modified,"non-executable launcher or core accepted")
    with tempfile.TemporaryDirectory() as home:
        folder=Path(home)
        (folder/"README.md").write_text("Only a README.")
        try:
            inventory(folder)
        except ValueError:
            pass
        else:
            raise AssertionError("README-only release passed")
    print("PASS rejected README-only, all mandatory omissions, unexpected files and wrong modes")


if __name__ == "__main__":
    test_native()
    test_layout()
