#!/usr/bin/env python3
import hashlib
import itertools
import json
import os
import random
from pathlib import Path
import struct
import shutil
import subprocess
import sys
import tempfile
import uuid
import zlib
from contextlib import redirect_stdout
from io import StringIO, BytesIO
from unittest.mock import patch
import doctor
from fat_health import check_fat_file
from proof_gate import obligations, validate
from doctor import invoke, EFI, GPT_CORE, PART_CORE

launcher = Path(__file__).resolve().with_name("VM Image Doctor.command")
def synthetic(sector=512, shared_table=False, single_partition=False):
    final = 255
    image = bytearray(256*sector)
    image[510:512] = b"\x55\xaa"
    image[450] = 0xee
    struct.pack_into("<II", image, 454, 1, final)
    table = bytearray(128*128)
    kinds = [EFI, uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")]
    for i,(start,end) in enumerate(((40,79),(80,207))[:1 if single_partition else 2]):
        off = i*128
        table[off:off+16] = kinds[i].bytes_le
        table[off+16:off+32] = uuid.UUID(int=i+10).bytes_le
        struct.pack_into("<QQ",table,off+32,start,end)
    blocks = (len(table) + sector - 1) // sector
    backup_lba = final - blocks
    for here, other, loc in ((1,final,2),(final,1,2 if shared_table else backup_lba)):
        head=bytearray(92)
        struct.pack_into("<8sIIIIQQQQ16sQIII",head,0,b"EFI PART",65536,92,0,0,here,other,2+blocks,backup_lba-1,
                         uuid.UUID(int=1).bytes_le,loc,128,128,zlib.crc32(table))
        struct.pack_into("<I",head,16,zlib.crc32(head))
        image[here*sector:here*sector+92]=head
        image[loc*sector:loc*sector+len(table)]=table
    start=40*sector
    struct.pack_into("<HB",image,start+11,512,1)
    struct.pack_into("<I",image,start+32,40)
    image[start+82:start+90]=b"FAT32   "
    image[start+510:start+512]=b"\x55\xaa"
    sb=(40 if single_partition else 80)*sector+1024
    struct.pack_into("<I",image,sb+4,16 if single_partition else 64)
    image[sb+56:sb+58]=b"\x53\xef"
    return image

def case(path, code, needle, *extra):
    before = (path.stat().st_size, path.stat().st_mtime_ns)
    r=subprocess.run([str(launcher),str(path),*extra],capture_output=True,text=True,timeout=12)
    if r.returncode != code or needle not in r.stdout+r.stderr:
        raise AssertionError((path.name, r.returncode, r.stdout, r.stderr))
    if before != (path.stat().st_size, path.stat().st_mtime_ns):
        raise AssertionError(f"changed input: {path.name}")
    print("PASS",path.name,needle)

def review_cases(t):
    for sector in (512, 4096):
        for mode, kwargs, code, reason in (
            ("valid", {}, 0, "STRUCTURAL PASS"),
            ("shared-array", {"shared_table": True}, 3, "partition array placement"),
            ("dual-marker", {"single_partition": True}, 2, "distinct partitions"),
        ):
            path = t/f"{mode}-{sector}.img"
            path.write_bytes(synthetic(sector, **kwargs))
            case(path, code, reason)
    for index, invalid in enumerate(("", " ", "0"*63, "g"*64)):
        path = t/f"invalid-digest-{index}.img"
        path.write_bytes(synthetic())
        case(path, 2, "expected a 64-digit SHA-256", "--expected-sha256", invalid)

def geometry_cases(t):
    for sector in (512, 4096):
        for name, field, value, message in (
            ("bad-revision", 8, 2, "malformed GPT header"),
            ("wrong-peer", 32, 253, "invalid GPT LBAs"),
            ("unsigned-range", 40, 1 << 63, "invalid GPT LBAs"),
            ("straddling-array", 72, 3, "partition array placement"),
            ("invalid-stride", 84, 384, "invalid entry size"),
            ("exceeds-array-budget", 80, 4096, "partition table exceeds bounds"),
        ):
            image = synthetic(sector)
            if name == "exceeds-array-budget":
                struct.pack_into("<I", image, sector+84, 4096)
            struct.pack_into("<Q" if field in (32,40,72) else "<I", image, sector+field, value)
            struct.pack_into("<I", image, sector+16, 0)
            struct.pack_into("<I", image, sector+16, zlib.crc32(image[sector:sector+92]))
            path = t/f"{name}-{sector}.img"
            path.write_bytes(image)
            case(path, 3, message)

    # Drive the native decoder directly with a field above 32 bits. No giant
    # image is needed to test correct interpretation of the high LBA word.
    raw = bytearray(synthetic()[512:604])
    last = (1 << 40) + 255
    lo, hi, start = 34, last - 33, last - 32
    supplied = (last, 1, lo, hi)
    struct.pack_into("<QQQQ", raw, 24, *supplied)
    struct.pack_into("<Q", raw, 72, start)
    wire = "\n".join(map(str, (512, last, last, *raw[8:56], *raw[72:92])))+"\n"
    got = subprocess.run([str(GPT_CORE)], input=wire, capture_output=True, text=True,
                         check=True, timeout=5).stdout.splitlines()
    r = ["OK", str(92), str(struct.unpack_from("<I", raw, 16)[0]),
         str(1), str(lo), str(hi), str(start), str(128), str(128),
         str(struct.unpack_from("<I", raw, 88)[0])]
    if got != r:
        raise AssertionError((got, r))
    print("PASS native decoder preserved high LBA words")

    isolated = t/"missing-native"
    isolated.mkdir()
    for name in (launcher.name, "doctor.py", "native_runtime.py", "platform_profile.py", "qcow2_header.py", "assurance.py", "assurance-policy-core", "fat_health.py", "ext_health.py", "release-identity.json", "image-verdict-core", "protective-mbr-core"):
        shutil.copy2(launcher.with_name(name), isolated)
    path = t/"native-required.img"
    path.write_bytes(synthetic())
    for corrupt_reply in (False, True):
        if corrupt_reply:
            fake = isolated/GPT_CORE.name
            fake.write_text("#!/bin/sh\nprintf 'OK\\n'\n")
            fake.chmod(0o700)
        got = subprocess.run([str(isolated/launcher.name), str(path)],
                             capture_output=True, text=True, check=False, timeout=5)
        if got.returncode != 2 or "NEEDS REVIEW" not in got.stderr or "STRUCTURAL PASS" in got.stdout:
            raise AssertionError((got.returncode, got.stdout, got.stderr))
        print("PASS native decoder unavailable or malformed output", corrupt_reply)

def assurance_cases(t):
    for sector in (512, 4096):
        for name, offset, data, message in (
            ("overlap", 128+32, struct.pack("<Q",79), "partition extents overlap"),
            ("outside", 128+40, struct.pack("<Q",255), "outside the GPT usable range"),
            ("reversed", 128+40, struct.pack("<Q",79), "is reversed"),
            ("duplicate-id", 128+16, uuid.UUID(int=10).bytes_le, "zero or duplicated"),
        ):
            image = synthetic(sector)
            table_size = 128*128
            for header_lba in (1,255):
                head = header_lba*sector
                table_lba = struct.unpack_from("<Q",image,head+72)[0]
                table = table_lba*sector
                image[table+offset:table+offset+len(data)] = data
                struct.pack_into("<I",image,head+88,zlib.crc32(image[table:table+table_size]))
                struct.pack_into("<I",image,head+16,0)
                struct.pack_into("<I",image,head+16,zlib.crc32(image[head:head+92]))
            path = t/f"{name}-{sector}.img"
            path.write_bytes(image)
            case(path, 3, message)
    for wire, verdict in (
        ("34\n255\n2\n80\n99\n40\n60\n","OVERLAP"),
        ("34\n255\n2\n40\n79\n80\n90\n","OK"),
        ("34\n255\n4097\n","INVALID"),
    ):
        got = subprocess.run([str(PART_CORE)], input=wire, capture_output=True, text=True,
                             check=True, timeout=5).stdout.strip()
        if got != verdict:
            raise AssertionError((got, verdict))
        print("PASS native partition stream", verdict)

    path = t/"json.img"
    data = synthetic()
    path.write_bytes(data)
    for extra, code, classification, digest in (
        ([],0,"STRUCTURAL PASS","not_compared"),
        (["--expected-sha256",hashlib.sha256(data).hexdigest()],0,"STRUCTURAL PASS","matched"),
        (["--expected-sha256","0"*64],3,"REJECT","mismatch"),
        (["--expected-sha256",""],2,"INVALID INPUT","not_compared"),
    ):
        result = subprocess.run([str(launcher), str(path), "--json", *extra],
                                capture_output=True, text=True, timeout=5)
        obj=json.loads(result.stdout)
        if (result.returncode, obj["verdict"], obj["checks"]["copy_identity"]) != (code,classification,digest):
            raise AssertionError((result.returncode,obj))
        if obj["schema_version"]!=1 or any(obj["checks"][k]!="not_tested" for k in
                                             ("boot","restore","filesystem_health")):
            raise AssertionError(obj)
        print("PASS JSON receipt", classification, digest)

    isolated = t/"missing-partitions"
    isolated.mkdir()
    for name in (launcher.name, "doctor.py", "native_runtime.py", "platform_profile.py", "qcow2_header.py", "assurance.py", "assurance-policy-core", "fat_health.py", "ext_health.py", "release-identity.json", "image-verdict-core", "protective-mbr-core", "gpt-header-core"):
        shutil.copy2(launcher.with_name(name), isolated)
    result = subprocess.run([str(isolated/launcher.name), str(path), "--json"],
                            capture_output=True, text=True, timeout=5)
    obj = json.loads(result.stdout)
    if result.returncode != 2 or obj["verdict"] != "NEEDS REVIEW" or obj["checks"]["gpt"] != "not_checked":
        raise AssertionError((result.returncode, obj))
    print("PASS missing partition core does not pass")

def comparison_cases(t):
    original = t/"original.img"
    target = t/"copied image.img"
    sample = synthetic()
    original.write_bytes(sample)
    target.write_bytes(sample)
    def run(label, code, copy_status, why=None, offset=None, source=original):
        before = target.read_bytes()
        r = subprocess.run([str(launcher), str(target), "--compare-to", str(source), "--json"],
                           capture_output=True, text=True, timeout=10)
        obj = json.loads(r.stdout)
        comparison = obj["comparison"]
        if (r.returncode != code or obj["checks"]["copy_identity"] != copy_status or
            (why is not None and (comparison is None or comparison["reason"] != why or
                                 comparison["first_different_byte"] != offset)) or
            obj["checks"]["restore"] != "not_tested" or target.read_bytes() != before):
            raise AssertionError((label,r.returncode,obj))
        print("PASS copy mode", label)

    run("identical independent files",0,"matched","match")
    r = subprocess.run([str(launcher.with_name("Compare VM Copy.command"))],
                       input=f"{original}\n{target}\n\n", capture_output=True, text=True, timeout=10)
    if r.returncode or "Copy matches original byte for byte." not in r.stdout:
        raise AssertionError((r.returncode, r.stdout, r.stderr))
    print("PASS interactive copy launcher with a path containing a space")
    altered = sample.copy()
    altered[-6000] ^= 1
    target.write_bytes(altered)
    run("first differing byte",3,"mismatch","different_byte",len(sample)-6000)
    target.write_bytes(sample[:-512])
    run("truncation length mismatch",3,"mismatch","different_length")
    target.write_bytes(sample)
    run("same path cannot count as a copy",2,"not_compared",source=target)
    hard = t/"hardlink.img"
    os.link(target, hard)
    run("hard link cannot count as a copy",2,"not_compared",source=hard)
    link = t/"symlink-original.img"
    link.symlink_to(original)
    run("symlink original refused",2,"not_compared",source=link)
    run("missing original refused",2,"not_compared",source=t/"absent.img")

    # Unrecognized containers may match byte-for-byte without passing structure.
    original.write_bytes(b"QFI\xfb"+bytes(2048))
    target.write_bytes(original.read_bytes())
    run("byte match does not imply structural pass",2,"matched","match")

    # Deterministically modify the original between comparison and final stat.
    original.write_bytes(sample)
    target.write_bytes(sample)
    baseline = original.read_bytes()
    def change_after_read(*args):
        out = real_compare(*args)
        original.write_bytes(baseline + b"\0")
        return out
    real_compare = doctor.compare_images
    output = StringIO()
    with patch.object(doctor, "compare_images", change_after_read), patch.object(
            sys, "argv", ["doctor.py", str(target), "--compare-to", str(original), "--json"]), redirect_stdout(output):
        code = doctor.main()
    obj = json.loads(output.getvalue())
    if code != 2 or obj["checks"]["copy_identity"] != "not_compared":
        raise AssertionError((code,obj))
    print("PASS changing original invalidates comparison")

def property_cases():
    seed=230681
    rng=random.Random(seed)
    for _ in range(96):
        lo,hi=34,220
        rows=sorted((a,a+rng.randrange(-2,15)) for a in
                    (rng.randrange(30,225) for _ in range(rng.randrange(0,10))))
        previous=0
        expected="OK"
        for first,last in rows:
            if not lo<=first<=last<=hi:
                expected="OUT_OF_RANGE"
                break
            if first<=previous:
                expected="OVERLAP"
                break
            previous=last
        wire=f"{lo}\n{hi}\n{len(rows)}\n"+"".join(f"{a}\n{b}\n" for a,b in rows)
        got=doctor.run_core(doctor.PART_CORE,wire).strip()
        if expected!=got:
            raise AssertionError((seed,rows,expected,got))
    print(f"PASS 96 deterministic native partition properties; seed {seed}")

def independent_fat_cases(t):
    # Minimal empty 1.44 MiB FAT12 image, independent from the VM inspector.
    volume=bytearray(2880*512)
    volume[:3]=b"\xeb\x3c\x90"
    volume[3:11]=b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII",volume,11,512,1,1,2,224,2880,0xf0,9,18,2,0,0)
    volume[54:62]=b"FAT12   "
    volume[510:512]=b"\x55\xaa"
    for start in (512,512+9*512):
        volume[start:start+3]=b"\xf0\xff\xff"
    p=t/"clean-fat.img"
    p.write_bytes(volume)
    tool=os.environ.get("IMAGE_DOCTOR_TEST_FAT_TOOL")
    if sys.platform.startswith("linux"):
        formatter=Path(tool).with_name("mkfs.fat") if tool else Path("/usr/sbin/mkfs.fat")
        if not formatter.is_file():
            raise AssertionError("native FAT fixture formatter is unavailable")
        subprocess.run([str(formatter),"-F","12",str(p)],check=True,stdout=subprocess.DEVNULL,timeout=15)
        volume=bytearray(p.read_bytes())
    if check_fat_file(p,tool)!="checked_clean":
        raise AssertionError("independent native FAT checker did not accept the FAT12 control")
    if sys.platform.startswith("linux"):
        volume[11:13]=bytes(2)  # invalid bytes-per-sector; actual independent checker refuses
    else:
        volume[:3]=bytes(3)
    p.write_bytes(volume)
    if check_fat_file(p,tool)!="checker_failed":
        raise AssertionError("independent native FAT checker accepted invalid FAT metadata")
    print("PASS independent FAT checker: clean control and damaged metadata")

def review_hardening_cases(t):
    for sector in (512,4096):
        for name, edit, value, code, reason in (
            ("origin",454,bytes(4),3,"protective MBR geometry"),
            ("span",458,bytes(4),3,"protective MBR geometry"),
            ("bootable",446,b"\x80",3,"protective MBR geometry"),
            ("duplicate",466,b"\xee",3,"exactly one protective MBR"),
            ("hybrid",466,b"\x83",2,"hybrid protective MBR"),
            ("nonempty-unused",470,b"\x01",3,"nonempty unused protective MBR"),
        ):
            image=synthetic(sector)
            image[edit:edit+len(value)]=value
            path=t/f"mbr-{name}-{sector}.img"
            path.write_bytes(image)
            case(path,code,reason)
    for last, length, expected in ((4294967295,4294967295,"OK"),
                                  (4294967296,4294967295,"OK"),
                                  (4294967296,4294967294,"GEOMETRY")):
        verdict=doctor.run_core(doctor.MBR_CORE, f"{last}\n1\n{length}\n0\n").strip()
        if verdict != expected:
            raise AssertionError((last,length,verdict))
        print("PASS protective MBR length saturation",last,length)
    got=subprocess.run([str(launcher), "~image_doctor_nonexistent_user_2468/a.img", "--json"],
                       capture_output=True,text=True,timeout=8)
    if got.returncode!=2 or json.loads(got.stdout)["verdict"]!="NEEDS REVIEW" or "Traceback" in got.stderr:
        raise AssertionError((got.returncode,got.stdout,got.stderr))
    print("PASS nonexistent home gets a controlled JSON receipt")

    root=Path(__file__).resolve().parent
    lock=json.loads((root/"proof-lock.json").read_text())
    rows=json.loads((root/"evidence"/"image_verdict-solver.json").read_text())
    for title, mutated in (
        ("duplicate", [rows[0]]*len(rows)),
        ("missing", rows[:-1]),
        ("unexpected", [{"name":rows[0]["name"],"status":rows[0]["status"],
                         "detail":rows[0]["detail"],"smt":rows[0]["smt"]+"\n; other"}]+rows[1:]),
        ("reassociated", [dict(rows[0],name="different contract")]+rows[1:]),
    ):
        (t/"image_verdict-solver.json").write_text(json.dumps(mutated))
        try:
            validate("image_verdict",root,t,lock)
        except ValueError:
            print("PASS proof lock refused",title)
        else:
            raise AssertionError(title)

def qualification_cases(t):
    from recovery_smoke import Console
    nonce=b"0123456789abcdef0123456789abcdef"
    ready=b"Darwin/arm64 (localhost) (console)\r\n"
    answer=b"DOCTOR_REPLY "+nonce+b" Darwin 25.5.0 arm64\r\n"
    each=((answer,False),(ready+answer,False))
    for data, expected in each:
        session=Console(nonce)
        session.feed(data)
        if session.uname is not None:
            raise AssertionError("premature boot result")
        if session.ready():
            transmission=BytesIO()
            session.send(transmission)
            if nonce in transmission.getvalue() or session.uname is not None:
                raise AssertionError("echo or premature output can satisfy challenge")
    session=Console(nonce)
    session.feed(ready)
    session.send(BytesIO())
    for wrong in (b"DOCTOR_RECOVERY_6197\n",answer.replace(b"arm64",b"x86_64"),
                  answer.replace(b"0123",b"0124"),answer.replace(b"Darwin",b"Linux")):
        session.feed(wrong)
        if session.uname is not None:
            raise AssertionError("wrong challenge response accepted")
    session.feed(answer[:19])
    if session.uname is not None:
        raise AssertionError("partial response accepted")
    session.feed(answer[19:])
    if session.uname!="Darwin 25.5.0 arm64":
        raise AssertionError(session.uname)
    try:
        Console(nonce,cap=5).feed(b"123456")
    except ValueError:
        pass
    else:
        raise AssertionError("console cap was not enforced")
    print("PASS recovery protocol premature stale wrong-architecture and truncated responses, fresh response and cap")

    target=t/"qualification.img"
    target.write_bytes(synthetic())
    expected=hashlib.sha256(target.read_bytes()).hexdigest()
    for extra in (
        ["--expected-sha256","0"*64,f"--expected-sha256={expected}"],
        ["--compare-to",str(target),"--compare-to",str(target)],
        ["--fingerprint","--fingerprint"],
        ["--expected-sha256",expected,"--fingerprint"],
    ):
        q=subprocess.run([str(launcher),str(target),"--json",*extra],text=True,capture_output=True,timeout=8)
        if q.returncode!=2 or json.loads(q.stdout)["verdict"]!="INVALID INPUT":
            raise AssertionError((q.returncode,q.stdout,q.stderr))
    print("PASS rejected repeated and conflicting identity options")
    q=subprocess.run([str(launcher),str(t/"missing.img"),"--json","--check-efi-fat","--check-ext"],
                     text=True,capture_output=True,timeout=8)
    c=json.loads(q.stdout)["checks"]
    if q.returncode!=2 or c["efi_fat_check"]!="requested_blocked" or c["ext_check"]!="requested_blocked":
        raise AssertionError((q.returncode,c))
    print("PASS blocked requested checks remain requested")

def main():
    count=0
    for g,e,x,d in itertools.product(range(3),range(2),range(2),range(3)):
        expected = "REJECT" if g==2 or d==2 else ("STRUCTURAL PASS" if g==1 and e and x else "NEEDS REVIEW")
        if invoke(g,e,x,d)!=expected:
            raise AssertionError((g,e,x,d,expected))
        count+=1
    print(f"PASS all {count} Anubis verdict combinations")
    with tempfile.TemporaryDirectory() as t:
        t=Path(t)
        image=synthetic()
        good=t/"good.img";good.write_bytes(image)
        case(good,0,"Primary and backup GPT agree")
        case(good,0,"Expected digest matched.", "--expected-sha256", hashlib.sha256(image).hexdigest())
        case(good,3,"Expected digest MISMATCH.", "--expected-sha256", "0"*64)
        path=t/"truncated.img";path.write_bytes(image[:-512]);case(path,3,"GPT structure rejected")
        path=t/"bad-primary.img";bad=image.copy();bad[512+16]^=1;path.write_bytes(bad);case(path,3,"header CRC mismatch")
        path=t/"bad-backup-table.img";bad=image.copy();bad[223*512+8]^=1;path.write_bytes(bad);case(path,3,"array CRC mismatch")
        path=t/"missing-fs.img";bad=image.copy();bad[80*512+1080:80*512+1082]=b"\0\0";path.write_bytes(bad);case(path,2,"NEEDS REVIEW")
        path=t/"root-only.img";path.write_bytes(image[80*512:208*512]);case(path,2,"not a full GPT boot disk")
        path=t/"qcow2.img";path.write_bytes(b"QFI\xfb"+bytes(2048));case(path,2,"not inspected")
        path=t/"symlink.img";path.symlink_to(good);case(path,2,"NEEDS REVIEW")
if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--review-only":
        with tempfile.TemporaryDirectory() as t:
            review_cases(Path(t))
            geometry_cases(Path(t))
            assurance_cases(Path(t))
            comparison_cases(Path(t))
            review_hardening_cases(Path(t))
            independent_fat_cases(Path(t))
            property_cases()
            qualification_cases(Path(t))
    else:
        main()
        with tempfile.TemporaryDirectory() as t:
            review_cases(Path(t))
            geometry_cases(Path(t))
            assurance_cases(Path(t))
            comparison_cases(Path(t))
            review_hardening_cases(Path(t))
            independent_fat_cases(Path(t))
            property_cases()
            qualification_cases(Path(t))
