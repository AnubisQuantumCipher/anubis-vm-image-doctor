"""Collect two actually reproduced native builds into a separate release stage."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

COMPONENTS=("image_verdict","gpt_header","gpt_partitions","protective_mbr","assurance_policy")
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def canon(value):return json.dumps(value,sort_keys=True,separators=(",",":")).encode()
def require(ok,msg):
    if not ok:raise ValueError(msg)
def manifest_check(root):
    manifest=root/"MANIFEST.sha256";seen=set()
    for line in manifest.read_text().splitlines():
        h,name=line.split("  ",1)
        require(re.fullmatch("[0-9a-f]{64}",h) is not None and name not in seen,"invalid evidence inventory")
        path=Path(name)
        require(not path.is_absolute() and ".." not in path.parts,"unsafe evidence member")
        target=root/path
        require(target.is_file() and not target.is_symlink() and sha(target)==h,"raw compiler evidence digest mismatch")
        seen.add(name)
    require({"artifact","solver.json","environment.json","analysis/proofs.json"}<=seen,"raw evidence inventory incomplete")
    return sha(manifest)

def collect(stage,first,second,compiler,output):
    sys.path.insert(0,str(stage))
    from proof_gate import obligations
    from platform_profile import host
    lock=json.loads((stage/"proof-lock.json").read_text());platform=host()
    pins=json.loads((stage/"compiler-pins.json").read_text())[platform]
    require(sha(compiler)==pins["compiler_sha256"]==lock["compiler_sha256"],"compiler identity not pinned")
    require(first!=second and first.is_dir() and second.is_dir(),"two independent build paths required")
    require((first/"out").resolve()!=(second/"out").resolve(),"duplicate build location")
    all_records={};copy_plan=[];archive_entries=[];total=0
    for stem in COMPONENTS:
        src=stage/(stem+".anb");source_sha=sha(src)
        require(source_sha==lock["components"][stem]["source_sha256"],"Anubis source lock differs")
        pair=[]
        for lab in (first,second):
            built=lab/"out"/("build-"+stem)
            evidence=list(built.glob("evidence-*"))
            require(len(evidence)==1,"ambiguous compiler evidence")
            ev=evidence[0];binary=built/"anubis_out";lowered=built/"anubis_out.rs"
            h=sha(binary);generated=sha(lowered)
            m=json.loads((ev/"manifest.json").read_text());full=json.loads((ev/"evidence.json").read_text())
            require(m["artifact_hash"]==full["artifact_hash"]==h==sha(ev/"artifact") and m["source_hash"]==source_sha and
                    full.get("verdict")=="PASS","compiler output not linked to evidence")
            require(json.loads((ev/"environment.json").read_text()).get("z3")=="unavailable","native-only environment evidence missing")
            require(not (lab/"z3-only.jsonl").exists() or (lab/"z3-only.jsonl").stat().st_size==0,"external solver fallback")
            solver=obligations(json.loads((ev/"solver.json").read_text()))
            require(solver==lock["components"][stem]["obligations"],"native formula lock differs")
            records=[json.loads(p.read_text()) for p in (lab/"reports").glob("*.json")]
            matched=[r for r in records if r.get("executable_sha256")==h and r.get("lowered_rust_sha256")==generated]
            require(len(matched)==1,"adapter record missing or reused")
            a=matched[0]
            require(a["adapter_sha256"]==sha(stage/"build-adapter/deterministic_cargo.py") and
                    a["cargo_lock_sha256"]==sha(stage/"build-adapter/Cargo.lock") and
                    a["manifest_sha256"]==sha(stage/"build-adapter/Cargo.toml"),"adapter input pin mismatch")
            pair.append({"artifact_sha256":h,"lowered_rust_sha256":generated,"compiler_manifest_sha256":sha(ev/"manifest.json"),
                         "compiler_inventory_sha256":manifest_check(ev),"solver_sha256":sha(ev/"solver.json"),
                         "formula_set_sha256":hashlib.sha256(canon(solver)).hexdigest(),
                         "obligations":len(solver),"adapter":a})
            if lab==first:
                copy_plan.extend([(binary,stage/(stem.replace("_","-")+"-core"),0o755),
                                  (ev/"solver.json",stage/"evidence"/(stem+"-solver.json"),0o644),
                                  (ev/"environment.json",stage/"evidence"/(stem+"-environment.json"),0o644),
                                  (lab/(stem+".log"),stage/"evidence"/(stem+"-build.txt"),0o644)])
            for f in [ev/"manifest.json",ev/"evidence.json",ev/"solver.json",ev/"environment.json",ev/"analysis/proofs.json",
                      *sorted((ev/"analysis/proofs").glob("*"))]:
                if f.is_file():
                    require(not f.is_symlink(),"unsafe raw proof member")
                    rel=f.relative_to(ev).as_posix()
                    name=("first" if lab==first else "second")+"/"+stem+"/"+rel
                    data=f.read_bytes()
                    # Do not publish absolute build paths, if compiler adds them.
                    require(all(x not in data for x in (b"/Users/",b"/home/qualifier/",b"/workspace/scratch/",b"/private/tmp/")),"private path in proof object")
                    archive_entries.append((name,data))
        require(pair[0]["artifact_sha256"]==pair[1]["artifact_sha256"] and pair[0]["lowered_rust_sha256"]==pair[1]["lowered_rust_sha256"] and
                pair[0]["formula_set_sha256"]==pair[1]["formula_set_sha256"],"clean native rebuild differs")
        all_records[stem]={"source_sha256":source_sha,"first":pair[0],"second":pair[1]}
        total+=pair[0]["obligations"]
    require(total==135,"native obligation total differs")
    archive=stage/"evidence/native-proof-objects.zip"
    with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for name,data in sorted(archive_entries):
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o100644<<16;z.writestr(info,data)
    require(archive.stat().st_size<=4<<20 and zipfile.ZipFile(archive).testzip() is None,"proof object archive invalid or oversized")
    for src,dest,mode in copy_plan:shutil.copyfile(src,dest);dest.chmod(mode)
    subprocess.run([sys.executable,"-B","release_identity.py"],cwd=stage,check=True)
    identity=json.loads((stage/"release-identity.json").read_text())
    record={"platform":platform,"compiler_sha256":sha(compiler),"source_commit":pins["source_commit"],
            "rust_version":pins["rust_version"],"new_clean_builds":2,"distinct_paths":True,"no_z3_fallback":True,
            "native_obligations_per_build":total,"native_identity":identity,"components":all_records,
            "proof_objects_sha256":sha(archive),"proof_objects_count":len(archive_entries),
            "vendor_inventory_sha256":sha(stage/"build-adapter/vendor-inventory.json")}
    output.write_text(json.dumps(record,sort_keys=True,indent=2)+"\n")
    print(platform,"five byte-identical executable and lowered-source pairs; 135 fresh locked native records per build")

if __name__=="__main__":
    collect(*(Path(x).resolve() for x in sys.argv[1:]))
