"""Produce or verify a complete release inventory and deterministic ZIP."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import zipfile

from release_spec import BINARIES, MAX_FILE, MAX_TOTAL, validate_release
GENERATED = BINARIES | {"release-identity.json"}
META = {"SHA256SUMS","release-inventory.json"}
CHUNK = 1 << 20

def hashfile(path):
    h=hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(CHUNK),b""):
            h.update(block)
    return h.hexdigest()

def classification(name):
    if name in GENERATED:
        return "build_output"
    if name.startswith("evidence/"):
        leaf=Path(name).name
        if leaf.endswith(("-solver.json","-environment.json","-build.txt")) or leaf=="native-proof-summary.txt":
            return "compiler_evidence"
        if leaf=="compiler-provenance.txt":
            return "reviewed_provenance"
        return "qualification_evidence"
    return "reviewed_source_or_docs"

def inventory(root):
    rows=[]
    total=0
    for path in sorted(root.rglob("*")):
        rel=path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError(f"unexpected symlink: {rel}")
        if path.is_dir():
            if rel not in ("evidence","build-adapter"):
                raise ValueError(f"unexpected release directory: {rel}")
            continue
        if rel in META:
            if not path.is_file() or not 0 < path.stat().st_size <= MAX_FILE:
                raise ValueError(f"invalid release metadata: {rel}")
            continue
        if not path.is_file() or "\n" in rel or "\r" in rel:
            raise ValueError(f"invalid release path: {rel}")
        size=path.stat().st_size
        total+=size
        if len(rows)>=160 or not 0<size<=MAX_FILE or total>MAX_TOTAL:
            raise ValueError("release inventory exceeded its resource limit")
        mode=stat.S_IMODE(path.stat().st_mode)
        rows.append({"path":rel,"sha256":hashfile(path),"bytes":path.stat().st_size,
                     "mode":mode,"origin":classification(rel)})
    validate_release(root, rows)
    return {"schema_version":1,"generated_metadata":sorted(META),"files":rows}

def create(root, bundle):
    if bundle.exists() or bundle.is_relative_to(root):
        raise ValueError("new archive must be outside release folder")
    for name in META:
        if (root/name).exists():
            raise ValueError("seal only a new staging directory")
    data=inventory(root)
    (root/"release-inventory.json").write_text(json.dumps(data,sort_keys=True,indent=2)+"\n")
    (root/"release-inventory.json").chmod(0o644)
    entries=[row["path"] for row in data["files"]]+["release-inventory.json"]
    (root/"SHA256SUMS").write_text("".join(f"{hashfile(root/name)}  {name}\n" for name in sorted(entries)))
    (root/"SHA256SUMS").chmod(0o644)
    with zipfile.ZipFile(bundle,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as out:
        for name in sorted(entries+["SHA256SUMS"]):
            info=zipfile.ZipInfo(name,date_time=(2026,1,1,0,0,0))
            info.create_system=3
            info.external_attr=(stat.S_IFREG | stat.S_IMODE((root/name).stat().st_mode)) << 16
            info.compress_type=zipfile.ZIP_DEFLATED
            out.writestr(info,(root/name).read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
    print(hashfile(bundle))

def verify(root,bundle,expected):
    if not bundle.is_file() or bundle.is_symlink() or not 0 < bundle.stat().st_size <= MAX_TOTAL + MAX_FILE:
        raise ValueError("archive is not a bounded regular file")
    if not re.fullmatch("[0-9a-fA-F]{64}",expected) or hashfile(bundle)!=expected.lower():
        raise ValueError("archive does not match the independently supplied SHA-256")
    actual=inventory(root)
    claim=json.loads((root/"release-inventory.json").read_text())
    if actual!=claim:
        raise ValueError("release inventory differs from unpacked files")
    with zipfile.ZipFile(bundle) as z:
        if sorted(z.namelist())!=sorted([r["path"] for r in claim["files"]]+list(META)):
            raise ValueError("archive path inventory mismatch")
        names = sorted([r["path"] for r in claim["files"]]+["release-inventory.json"])
        checksums = "".join(f"{hashfile(root/name)}  {name}\n" for name in names)
        if (root/"SHA256SUMS").read_text()!=checksums:
            raise ValueError("checksum manifest differs from payload")
        for name in z.namelist():
            found=z.getinfo(name)
            expected_mode=stat.S_IFREG | stat.S_IMODE((root/name).stat().st_mode)
            if (found.file_size != (root/name).stat().st_size
                    or found.external_attr >> 16 != expected_mode or found.create_system != 3):
                raise ValueError(f"archive metadata differs: {name}")
            with z.open(name) as member:
                h=hashlib.sha256()
                for block in iter(lambda:member.read(CHUNK),b""):
                    h.update(block)
            if h.hexdigest()!=hashfile(root/name):
                raise ValueError(f"extracted bytes differ: {name}")
    print("Whole-release archive and extracted inventory match.")

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("action",choices=("create","verify"))
    ap.add_argument("root",type=Path)
    ap.add_argument("archive",type=Path)
    ap.add_argument("--expected-sha256")
    args=ap.parse_args()
    try:
        if args.action=="create":
            create(args.root.resolve(),args.archive.resolve())
        elif args.expected_sha256:
            verify(args.root,args.archive,args.expected_sha256)
        else:
            ap.error("verification requires an independently supplied archive hash")
    except (OSError,ValueError,KeyError,TypeError,zipfile.BadZipFile) as exc:
        raise SystemExit(str(exc))

if __name__=="__main__":
    main()
