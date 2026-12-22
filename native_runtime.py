"""Bound native protocol I/O and check packaged component identities."""
from contextlib import ExitStack
import hashlib
import json
from platform_profile import host,check_binary
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import tempfile
import time

APP = Path(__file__).resolve().parent
MAX_CORE = 2 << 20
MAX_REPLY = 4096
MAX_WIRE = 200_000
NATIVE_TIMEOUT = 5

def checked_file(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit or info.st_mode & 0o022:
            raise RuntimeError(f"unsafe or oversized application component: {path.name}")
        data = handle.read(limit+1)
        if len(data) != info.st_size:
            raise RuntimeError(f"application component changed: {path.name}")
        return data

def identity():
    info = json.loads(checked_file(APP / "release-identity.json", 16384))
    if not isinstance(info,dict) or set(info)!={"build_id","native_sha256","platform"} or not isinstance(info["native_sha256"],dict):
        raise RuntimeError("invalid local release identity")
    if info["platform"] != host():
        raise RuntimeError("native package platform mismatch")
    native = info["native_sha256"]
    if not all(isinstance(value,str) and re.fullmatch("[0-9a-f]{64}",value) for value in native.values()):
        raise RuntimeError("invalid native digest in local release identity")
    if hashlib.sha256(json.dumps(native, sort_keys=True).encode()).hexdigest() != info["build_id"]:
        raise RuntimeError("inconsistent local release identity")
    return info

def read_reply(process, deadline):
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline-time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise RuntimeError("native component timed out")
            block = os.read(process.stdout.fileno(), MAX_REPLY+1-len(output))
            if not block:
                break
            output.extend(block)
            if len(output)>MAX_REPLY:
                raise RuntimeError("native component exceeded output limit")
    if process.wait(timeout=max(0,deadline-time.monotonic())) != 0:
        raise RuntimeError("native component failed")
    return output.decode("ascii")

def run_core(core, wire):
    data = wire.encode("ascii")
    if len(data)>MAX_WIRE:
        raise RuntimeError("native input exceeds protocol limit")
    info = identity()
    binary = checked_file(core, MAX_CORE)
    if info["native_sha256"].get(core.name) != hashlib.sha256(binary).hexdigest():
        raise RuntimeError(f"native component digest mismatch: {core.name}")
    try:
        check_binary(binary)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc
    # Run the checked bytes from a private directory, not a reopened original path.
    with tempfile.TemporaryDirectory(prefix="image-doctor-core-") as root, tempfile.TemporaryFile() as stdin:
        path = Path(root) / core.name
        path.write_bytes(binary)
        path.chmod(0o500)
        stdin.write(data)
        stdin.seek(0)
        with subprocess.Popen([str(path)],stdin=stdin,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as child:
            try:
                return read_reply(child,time.monotonic()+NATIVE_TIMEOUT)
            finally:
                if child.poll() is None:
                    child.kill()
