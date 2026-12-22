"""Opt-in normal BIOS boot of a trusted, pinned Linux x86-64 cloud-init raw disk."""
from recovery_engine import BIOS, create_seed, render_guest, cli as recovery_cli, CODE_BYTES, VARS_BYTES
from linux_recovery import responses
import hashlib
import json
import os
import stat

from bundle import FILE, HEX, need, signature, unique, read_exact

MAX_MANIFEST=65536
MAX_GUEST_FILE=32<<20
MAX_GUEST_TOTAL=64<<20
MAX_ITEMS=64

GUEST_CODE = r'''import os,sys,stat,json,hashlib,platform
def read_member(name,expected):
    parts=name.split("/")[1:]
    fd=os.open("/",os.O_RDONLY|os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            new=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd);fd=new
        child=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        try:
            before=os.fstat(child)
            if not stat.S_ISREG(before.st_mode) or before.st_size!=expected["bytes"]:
                return False
            h=hashlib.sha256()
            remaining=before.st_size
            while remaining:
                block=os.read(child,min(remaining,1<<20))
                if not block:return False
                h.update(block);remaining-=len(block)
            after=os.fstat(child)
            return (before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_size,after.st_mtime_ns,after.st_ctime_ns) and h.hexdigest()==expected["sha256"]
        finally: os.close(child)
    finally: os.close(fd)
nonce=NONCE_PLACEHOLDER
manifest=MANIFEST_PLACEHOLDER
with open("/dev/ttyS0","w") as out:
    def send(message): print(message,file=out,flush=True)
    send("IMAGE-DOCTOR-BOOT "+nonce+" "+platform.system()+" "+platform.machine())
    if hashlib.sha256(b"abc").hexdigest()=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad":
        send("IMAGE-DOCTOR-APP "+nonce+" PASS")
    try:
        matched=all(read_member(row["path"],row) for row in manifest)
    except (OSError,ValueError):matched=False
    send("IMAGE-DOCTOR-FILES "+nonce+(" PASS" if matched else " FAIL"))
'''

def validate_manifest(data):
    need(type(data) is dict and set(data)=={"schema","files"} and type(data["schema"]) is int and data["schema"]==1,
         "invalid guest manifest schema")
    rows=data["files"]
    need(type(rows) is list and 1<=len(rows)<=MAX_ITEMS,"invalid guest manifest count")
    seen=set();total=0
    for row in rows:
        need(type(row) is dict and set(row)=={"path","bytes","sha256"},"invalid guest manifest row")
        name=row["path"]
        need(type(name) is str and 1<len(name)<=1024 and name.startswith("/") and
             all(p not in ("",".","..") for p in name.split("/")[1:]) and
             not any(ord(c)<32 or ord(c)==127 for c in name),"invalid absolute guest file path")
        need(name not in seen,"duplicate guest file")
        seen.add(name)
        need(type(row["bytes"]) is int and 0<=row["bytes"]<=MAX_GUEST_FILE and
             type(row["sha256"]) is str and HEX.fullmatch(row["sha256"]) is not None,"invalid guest file size or digest")
        total+=row["bytes"]
        need(total<=MAX_GUEST_TOTAL,"guest file byte limit")
    return rows

def load_manifest(path,expected):
    need(HEX.fullmatch(expected) is not None,"invalid guest manifest digest")
    fd=os.open(path,FILE)
    try:
        info=os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0<info.st_size<=MAX_MANIFEST,"guest manifest size/type refused")
        data=read_exact(fd,0,info.st_size,info.st_size)
        need(signature(os.fstat(fd))==signature(info),"guest manifest changed")
        need(hashlib.sha256(data).hexdigest()==expected,"guest manifest digest mismatch")
    finally:os.close(fd)
    return validate_manifest(json.loads(data,object_pairs_hook=unique))

def make_seed(work,nonce,manifest,tool):
    create_seed(work,nonce,render_guest(GUEST_CODE,nonce,manifest),tool)

def file_response(console,nonce):
    lines=[line.strip() for line in console.decode("utf-8","replace").splitlines()]
    boot="IMAGE-DOCTOR-BOOT "+nonce+" Linux x86_64"
    app="IMAGE-DOCTOR-APP "+nonce+" PASS"
    okay="IMAGE-DOCTOR-FILES "+nonce+" PASS"
    fail="IMAGE-DOCTOR-FILES "+nonce+" FAIL"
    b,a=responses(console,nonce)
    if not b or not a:return "not_observed"
    mapped=[i for i,line in enumerate(lines) if line in (okay,fail)]
    if len(mapped)!=1 or not lines.index(boot)<lines.index(app)<mapped[0]:return "not_observed"
    return "passed" if lines[mapped[0]]==okay else "failed"

def cli(argv):
    return recovery_cli(argv,BIOS,make_seed)
