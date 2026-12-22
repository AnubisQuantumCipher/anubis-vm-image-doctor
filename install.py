#!/usr/bin/env python3
"""First Light-style, user-local installation of a qualified native package."""
import argparse
import hashlib
import json
import os
import plistlib
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from platform_profile import host, check_binary

MAX_ARCHIVE = 28 << 20
MAX_FILE = 4 << 20
MAX_FILES = 160
MAX_TOTAL = 24 << 20
REPO = "https://github.com/AnubisQuantumCipher/anubis-vm-image-doctor"

def verified_hash(path, expected):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
        raise ValueError("expected a full, externally obtained SHA-256")
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("unsupported package file")
    with path.open("rb") as f:
        digest = hashlib.sha256()
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
        if digest.hexdigest() != expected.lower():
            raise ValueError("package digest mismatch")

def extract_checked(archive, destination):
    seen = set(); total = 0
    with zipfile.ZipFile(archive) as package:
        for info in package.infolist():
            path = PurePosixPath(info.filename)
            mode = info.external_attr >> 16
            if (len(seen)>=MAX_FILES or info.filename in seen or path.is_absolute()
                or any(p in (".","..") for p in path.parts) or path.as_posix()!=info.filename
                or len(path.parts)>2 or (len(path.parts)==2 and path.parts[0] not in ("evidence","build-adapter"))
                or not stat.S_ISREG(mode) or mode & 0o7022 or not 0<info.file_size<=MAX_FILE):
                raise ValueError("unsafe archive member")
            total += info.file_size
            if total>MAX_TOTAL:
                raise ValueError("package size budget exceeded")
            seen.add(info.filename)
            output=destination/path
            output.parent.mkdir(exist_ok=True)
            with package.open(info) as source, output.open("xb") as sink:
                data=source.read(MAX_FILE+1)
                if len(data)!=info.file_size:
                    raise ValueError("inconsistent archive length")
                sink.write(data)
            output.chmod(stat.S_IMODE(mode))

def validate_target(root, target):
    """Refuse a mismatched native package before running any payload code."""
    identity = json.loads((root/"release-identity.json").read_text())
    if identity.get("platform") != target or target != host():
        raise ValueError("archive native platform does not match this host")
    names = {"image-verdict-core","gpt-header-core","gpt-partitions-core",
             "protective-mbr-core","assurance-policy-core"}
    if set(identity["native_sha256"]) != names:
        raise ValueError("archive native component set differs")
    for name in sorted(names):
        candidate = root/name
        if not candidate.is_file() or not 0 < candidate.stat().st_size <= 2<<20:
            raise ValueError("archive native component missing or oversized")
        check_binary(candidate.read_bytes())


def readiness(root):
    fixture = "from test_doctor import synthetic; import pathlib,sys; pathlib.Path(sys.argv[1]).write_bytes(synthetic())"
    env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"}
    with tempfile.TemporaryDirectory(prefix="doctor-first-light-") as tmp:
        sample=Path(tmp)/"known-good.img"
        subprocess.run([sys.executable,"-B","-c",fixture,str(sample)],cwd=root,env=env,check=True,timeout=10)
        expected=hashlib.sha256(sample.read_bytes()).hexdigest()
        check=subprocess.run([sys.executable,"-B",str(root/"doctor.py"),str(sample),"--json","--expected-sha256",expected],cwd=root,env=env,capture_output=True,text=True,check=True,timeout=20)
        data=json.loads(check.stdout)
        if data["verdict"]!="STRUCTURAL PASS" or data["checks"]["copy_identity"]!="matched" or hashlib.sha256(sample.read_bytes()).hexdigest()!=expected:
            raise ValueError("installed package failed live readiness check")
        # Run the actual installed migration CLI, not just its imported helper.
        vm=Path(tmp)/"ready.utm"
        (vm/"Data").mkdir(parents=True)
        shutil.copyfile(sample,vm/"Data/system.raw")
        config={"ConfigurationVersion":4,"Backend":"QEMU","QEMU":{"UEFIBoot":False,
                "TPMDevice":False,"AdditionalArguments":[]},"Drive":[{"Identifier":"system","ImageName":"system.raw"}]}
        (vm/"config.plist").write_bytes(plistlib.dumps(config))
        command=[sys.executable,"-B",str(root/"doctor.py")]
        manifest=subprocess.run(command+["utm-migration-manifest",str(vm)],cwd=root,env=env,
                                capture_output=True,check=True,timeout=20).stdout
        manifest_path=Path(tmp)/"manifest.json";manifest_path.write_bytes(manifest)
        pin=hashlib.sha256(manifest).hexdigest()
        migrated=subprocess.run(command+["utm-migration-verify",str(vm),"--manifest",str(manifest_path),
                           "--expected-manifest-sha256",pin],cwd=root,env=env,capture_output=True,check=True,timeout=20)
        audited=subprocess.run(command+["utm-audit",str(vm),str(vm)],cwd=root,env=env,
                               capture_output=True,check=False,timeout=20)
        result=json.loads(migrated.stdout);alias=json.loads(audited.stdout)
        if (result.get("migration_policy")!="passed" or result.get("manifest_identity")!="matched"
                or audited.returncode!=3 or alias.get("duplicate_bundle_roots")!=[[0,1]]
                or result.get("original_disposal_authorized") is not False
                or alias.get("original_disposal_authorized") is not False):
            raise ValueError("installed migration readiness check failed")
        return data["build_id"]

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,help="local qualified package; otherwise download exact platform asset")
    p.add_argument("--version",default="v1.0.0")
    p.add_argument("--sha256",required=True,help="trusted exact archive fingerprint from release")
    p.add_argument("--prefix",type=Path,default=Path.home()/".local/share/anubis-vm-image-doctor")
    p.add_argument("--apply",action="store_true",help="install; default previews without changing files")
    a=p.parse_args()
    try:
        target=host()
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?",a.version):
            raise ValueError("invalid version")
        if not re.fullmatch(r"[a-fA-F0-9]{64}",a.sha256):
            raise ValueError("invalid archive fingerprint")
        dest=a.prefix.expanduser().resolve()/a.version/target
        asset=f"Anubis-VM-Image-Doctor-{a.version}-{target}.zip"
        url=f"{REPO}/releases/download/{a.version}/{asset}"
        print(f"PLAN: platform={target}; source={a.archive or url}; destination={dest}")
        if not a.apply:
            return 0
        if dest.exists() or dest.is_symlink():
            raise ValueError("destination already exists; no overwrite")
        if a.archive:
            verified_hash(a.archive,a.sha256)
        dest.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".doctor-stage-",dir=dest.parent) as temp:
            tmp=Path(temp); archive=tmp/"package.zip"; payload=tmp/"application"; payload.mkdir()
            if a.archive:
                verified_hash(a.archive,a.sha256)
                shutil.copyfile(a.archive,archive)
            else:
                with urllib.request.urlopen(url,timeout=30) as response, archive.open("xb") as output:
                    data=response.read(MAX_ARCHIVE+1)
                    if len(data)>MAX_ARCHIVE:
                        raise ValueError("download exceeds budget")
                    output.write(data)
            verified_hash(archive,a.sha256)
            extract_checked(archive,payload)
            validate_target(payload,target)
            subprocess.run([sys.executable,"-B",str(payload/"qualification.py"),"verify",str(payload),str(archive),"--expected-sha256",a.sha256],check=True,timeout=60)
            build_id=readiness(payload)
            os.rename(payload,dest)
            # Recheck the final installed path before advertising READY.
            try:
                final=readiness(dest)
                if final!=build_id:
                    raise ValueError("installed build identity changed")
            except Exception:
                os.rename(dest,payload)  # roll back only the just-installed directory
                raise
            print(json.dumps({"state":"ready","platform":target,"version":a.version,"build_id":build_id,"command":str(dest/"doctor.py")},sort_keys=True))
            print(f"Run: python3 '{dest/'doctor.py'}' IMAGE --json")
        return 0
    except (OSError,ValueError,KeyError,subprocess.SubprocessError,zipfile.BadZipFile) as exc:
        print(f"NOT READY: {exc}",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
