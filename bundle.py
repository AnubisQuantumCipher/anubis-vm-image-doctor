"""Portable, read-only bundle evidence. No guest execution or dependency following outside root."""
import argparse
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
import struct
import sys
from contextlib import contextmanager

from assurance import decide, PASSED, FAILED, BLOCKED, NOT_TESTED

MAX_FILES = 4096
MAX_DEPTH = 24
MAX_MANIFEST = 8 << 20
MAX_BYTES = 16 << 40
MAX_CHAIN = 64
CHUNK = 8 << 20
HEX = re.compile(r"[0-9a-f]{64}")
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class Invalid(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Invalid(message)


def path_parts(value):
    need(isinstance(value, str) and 0 < len(value.encode("utf-8")) <= 4096,
         "invalid member path")
    parts = value.split("/")
    need(len(parts) <= MAX_DEPTH and all(x not in ("", ".", "..") and
         len(x.encode("utf-8")) <= 255 for x in parts) and
         not any(ord(c) < 32 or ord(c) == 127 or c in "\\:" for c in value),
         "unsafe member path")
    return parts


def signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def member(root, name):
    parts = path_parts(name)
    parent = os.dup(root)
    try:
        for part in parts[:-1]:
            child = os.open(part, DIR, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], FILE, dir_fd=parent)
        try:
            need(stat.S_ISREG(os.fstat(fd).st_mode), "nonregular member")
            yield fd
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def inventory(root):
    rows = {}
    dirs = {}
    total = 0
    def walk(fd, prefix, depth):
        nonlocal total
        need(depth <= MAX_DEPTH, "directory depth exceeded")
        dirs[prefix] = signature(os.fstat(fd))
        with os.scandir(fd) as entries:
            for entry in entries:
                name = prefix + entry.name
                path_parts(name)
                need(len(rows) + len(dirs) < MAX_FILES, "inventory limit exceeded")
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(entry.name, DIR, dir_fd=fd)
                    try:
                        need(signature(os.fstat(child)) == signature(info), "directory changed")
                        walk(child, name + "/", depth + 1)
                    finally:
                        os.close(child)
                else:
                    need(stat.S_ISREG(info.st_mode), "symlink or special file refused")
                    total += info.st_size
                    need(total <= MAX_BYTES, "logical byte budget exceeded")
                    rows[name] = signature(info)
    walk(root, "", 0)
    return rows, dirs


def read_exact(fd, offset, length, size):
    need(0 <= offset <= size and 0 <= length <= size - offset, "out-of-bounds disk metadata")
    data = os.pread(fd, length, offset)
    need(len(data) == length, "short read")
    return data


def qcow_reference(fd, size, strict=False):
    """Conservative v2/v3 metadata subset; no automatic QEMU format probing."""
    h = read_exact(fd, 0, min(size, 104), size)
    need(len(h) >= 72 and h[:4] == b"QFI\xfb", "invalid QCOW2 header")
    version, backing, length, bits, virtual, crypt = struct.unpack_from(">IQIIQI", h, 4)
    need(version in (2, 3) and 9 <= bits <= 21 and virtual > 0 and not crypt,
         "unsupported QCOW2 geometry or encryption")
    if strict:
        need(virtual <= MAX_BYTES,"QCOW2 virtual capacity exceeds checking profile")
    cluster = 1 << bits
    end = min(cluster, size)
    start = 72
    if version == 3:
        need(len(h) >= 104, "truncated QCOW2 v3")
        flags = struct.unpack_from(">Q", h, 72)[0]
        need(flags == 0, "QCOW2 incompatible, dirty, corrupt or external-data features refused")
        start = struct.unpack_from(">I", h, 100)[0]
        need(104 <= start <= end and start % 8 == 0, "invalid QCOW2 header size")
    need((backing == 0 and length == 0) or
         (start <= backing <= end and 1 <= length <= 1023 and length <= end-backing),
         "invalid backing reference")
    limit = backing if backing else end
    fmt = None
    seen_tags = set()
    terminated = False
    for _ in range(256):
        need(start + 8 <= limit, "QCOW2 extensions lack terminator")
        tag, n = struct.unpack(">II", read_exact(fd, start, 8, size))
        start += 8
        if tag == 0:
            need(n == 0, "invalid extension terminator")
            terminated = True
            break
        if strict:
            need(tag in (0xe2792aca, 0x6803f857) and tag not in seen_tags,
                 "QCOW2 extension not qualified for external checking")
            seen_tags.add(tag)
        padded = (n + 7) & ~7
        need(padded <= limit-start, "invalid extension bounds")
        need(tag != 0x44415441, "external data dependency refused")
        if tag == 0xe2792aca:
            need(fmt is None and n in (3, 5), "invalid backing format")
            fmt = read_exact(fd, start, n, size).decode("ascii")
            need(fmt in ("raw", "qcow2"), "unsupported backing format")
        start += padded
    need(terminated, "extension count exceeded")
    if not backing:
        need(fmt is None, "orphan backing format")
        return None
    need(fmt is not None, "backing format must be explicit")
    target = read_exact(fd, backing, length, size).decode("utf-8")
    path_parts(target)
    return target, fmt


def digest_member(root, name, expected):
    with member(root, name) as fd:
        need(signature(os.fstat(fd)) == expected, "member changed before read")
        size = expected[3]
        h = hashlib.sha256()
        for off in range(0, size, CHUNK):
            h.update(read_exact(fd, off, min(CHUNK, size-off), size))
        need(signature(os.fstat(fd)) == expected, "member changed while reading")
        return {"path": name, "bytes": size, "sha256": h.hexdigest()}


def dependencies(root, rows, disks, strict=False):
    checked = {}
    depths = {}
    def visit(name, fmt, chain):
        need(len(chain) < MAX_CHAIN and name not in chain, "backing cycle or chain limit")
        need(name in rows and rows[name][3] > 0, "missing or empty disk member")
        if name in checked:
            need(checked[name]["format"] == fmt, "conflicting disk format declarations")
            need(len(chain) + depths[name] <= MAX_CHAIN, "backing chain limit")
            return
        with member(root, name) as fd:
            need(signature(os.fstat(fd)) == rows[name], "disk changed before inspection")
            size = rows[name][3]
            magic = read_exact(fd, 0, min(4, size), size)
            need(fmt in ("raw", "qcow2") and (magic == b"QFI\xfb") == (fmt == "qcow2"),
                 "declared disk format mismatch")
            ref = qcow_reference(fd, size, strict) if fmt == "qcow2" else None
            need(signature(os.fstat(fd)) == rows[name], "disk changed during inspection")
        target = None
        if ref:
            relative, backing_format = ref
            target = str(PurePosixPath(name).parent / relative)
            path_parts(target)
            visit(target, backing_format, chain + [name])
        depths[name] = 1 if target is None else 1 + depths[target]
        checked[name] = {"path": name, "format": fmt, "backing": target}
    need(1 <= len(disks) <= MAX_CHAIN, "explicit disk declarations required")
    for row in disks:
        need(type(row) is dict and set(row) == {"path", "format"}, "invalid disk declaration")
        visit(row["path"], row["format"], [])
    return [checked[name] for name in sorted(checked)]


def capture(root_path, disks, required):
    root = os.open(root_path, DIR)
    try:
        initial = inventory(root)
        rows, dirs = initial
        need(len(required) == len(set(required)) and len(disks) == len({r["path"] for r in disks}),
             "duplicate requirements")
        for name in required:
            path_parts(name)
            need(name in rows, "missing required member")
        deps = dependencies(root, rows, disks)
        objects = [digest_member(root, name, rows[name]) for name in sorted(rows)]
        need(inventory(root) == initial and signature(os.stat(root_path, follow_symlinks=False)) ==
             signature(os.fstat(root)), "bundle changed during inspection")
        return {"schema": 1, "files": objects, "directories": sorted(dirs),
                "disks": disks, "required": sorted(required), "dependencies": deps}
    finally:
        os.close(root)


def canonical(data):
    return (json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":"))+"\n").encode()


def unique(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result, "duplicate JSON key")
        result[k] = v
    return result


def load_manifest(path, expected):
    need(HEX.fullmatch(expected) is not None, "expected manifest SHA-256 must be 64 lowercase hex digits")
    fd = os.open(path, FILE)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_MANIFEST, "manifest size/type refused")
        raw = read_exact(fd, 0, info.st_size, info.st_size)
        need(signature(os.fstat(fd)) == signature(info), "manifest changed")
    finally:
        os.close(fd)
    need(hashlib.sha256(raw).hexdigest() == expected, "manifest digest mismatch")
    data = json.loads(raw, object_pairs_hook=unique)
    need(type(data) is dict and set(data) == {"schema","files","directories","disks","required","dependencies"}
         and type(data["schema"]) is int and data["schema"] == 1 and canonical(data) == raw, "invalid or noncanonical manifest")
    need(all(type(data[k]) is list for k in ("files","directories","disks","required","dependencies")),
         "invalid manifest fields")
    need(len(data["files"])+len(data["directories"])<=MAX_FILES and
         1<=len(data["disks"])<=MAX_CHAIN and len(data["dependencies"])<=MAX_FILES and
         len(data["required"])<=MAX_FILES,"manifest count limit")
    files=set();total=0
    for row in data["files"]:
        need(type(row) is dict and set(row)=={"path","bytes","sha256"},"invalid manifest file row")
        name=row["path"];path_parts(name)
        need(name not in files and type(row["bytes"]) is int and 0<=row["bytes"]<=MAX_BYTES and
             type(row["sha256"]) is str and HEX.fullmatch(row["sha256"]) is not None,"invalid manifest file identity")
        files.add(name);total+=row["bytes"]
        need(total<=MAX_BYTES,"manifest logical byte budget exceeded")
    dirs=set()
    for name in data["directories"]:
        need(type(name) is str and (name=="" or name.endswith("/")),"invalid manifest directory")
        if name:path_parts(name[:-1])
        need(name not in dirs,"duplicate manifest directory");dirs.add(name)
    need("" in dirs,"missing root directory")
    required=set()
    for name in data["required"]:
        path_parts(name);need(name in files and name not in required,"invalid manifest required member");required.add(name)
    disks=set()
    for row in data["disks"]:
        need(type(row) is dict and set(row)=={"path","format"},"invalid manifest disk row")
        name=row["path"];path_parts(name)
        need(name in files and name not in disks and row["format"] in ("raw","qcow2"),"invalid manifest disk identity")
        disks.add(name)
    dependencies_seen=set()
    for row in data["dependencies"]:
        need(type(row) is dict and set(row)=={"path","format","backing"},"invalid manifest dependency row")
        name=row["path"];path_parts(name)
        backing=row["backing"]
        if backing is not None:path_parts(backing)
        need(name in files and name not in dependencies_seen and row["format"] in ("raw","qcow2") and
             (backing is None or backing in files),"invalid manifest dependency identity")
        dependencies_seen.add(name)
    need(disks<=dependencies_seen,"manifest omitted declared disk dependencies")
    return data


def cli(argv):
    parser = argparse.ArgumentParser(prog="doctor.py "+argv[0])
    parser.add_argument("root")
    if argv[0] == "bundle-manifest":
        parser.add_argument("--disk", action="append", nargs=2, metavar=("FORMAT","RELATIVE_PATH"), required=True)
        parser.add_argument("--require", action="append", default=[])
    else:
        parser.add_argument("--manifest", required=True)
        parser.add_argument("--expected-manifest-sha256", required=True)
    args = parser.parse_args(argv[1:])
    try:
        if argv[0] == "bundle-manifest":
            disks = sorted(({"path": p, "format": f} for f,p in args.disk), key=lambda x:x["path"])
            manifest = capture(args.root, disks, args.require)
            encoded = canonical(manifest)
            need(len(encoded) <= MAX_MANIFEST, "manifest serialization budget exceeded")
            sys.stdout.buffer.write(encoded)
            return 0
        expected = load_manifest(args.manifest, args.expected_manifest_sha256)
        actual = capture(args.root, expected["disks"], expected["required"])
        match = actual == expected
        print(json.dumps({"manifest_identity": "matched" if match else "mismatch",
            "declared_dependency_closure": "passed",
            "bundle_policy": decide(PASSED if match else FAILED, PASSED),
            "full_recovery_policy": decide(PASSED if match else FAILED, PASSED, NOT_TESTED),
            "filesystem_health": "not_tested", "guest_boot": "not_tested",
            "application_recovery": "not_tested", "hypervisor_configuration": "not_tested",
            "manifest_sha256": args.expected_manifest_sha256, "members": len(actual["files"])}))
        return 0 if match else 3
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, RecursionError, struct.error) as exc:
        print(json.dumps({"bundle_policy":"incomplete","full_recovery_policy":"incomplete",
                          "error":str(exc),"guest_boot":"not_tested"}))
        return 2
