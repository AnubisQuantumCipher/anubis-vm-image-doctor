#!/usr/bin/env python3
"""Read-only raw GPT VM image preflight. The final verdict comes from Anubis."""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import shutil
import struct
import subprocess
import sys
import uuid
import zlib
from native_runtime import identity, run_core
from qcow2_header import observe as observe_qcow2
from fat_health import check_fat
from ext_health import check_ext_candidates, ExtBudget
from assurance import NOT_TESTED, PASSED, FAILED, BLOCKED, checker_status, decide

CORE = Path(__file__).resolve().with_name("image-verdict-core")
GPT_CORE = CORE.with_name("gpt-header-core")
PART_CORE = CORE.with_name("gpt-partitions-core")
MBR_CORE = CORE.with_name("protective-mbr-core")
EFI = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
MAX_TABLE = 1 << 20
MAX_PARTITIONS = 4096

class Unsupported(Exception):
    pass

class Damage(Exception):
    pass

def read(fd, offset, count, total):
    if offset < 0 or count < 0 or offset + count > total:
        raise Damage("a referenced range is outside the file")
    data = os.pread(fd, count, offset)
    if len(data) != count:
        raise Damage("a referenced range could not be read completely")
    return data

def header(fd, sector, disk_size, location):
    raw = read(fd, location * sector, sector, disk_size)
    if raw[:8] != b"EFI PART":
        raise Damage(f"missing GPT header at LBA {location}")
    last = disk_size // sector - 1
    # Preserve byte order; the native reader owns the little-endian decode.
    wire = "\n".join(map(str, (sector, last, location, *raw[8:56], *raw[72:92]))) + "\n"
    reply = run_core(GPT_CORE, wire).splitlines()
    failures = {
        "HEADER": "unsupported or malformed GPT header",
        "LBA": "invalid GPT LBAs",
        "ARRAY": "partition table exceeds bounds or has an invalid entry size",
        "PLACEMENT": "invalid GPT partition array placement",
    }
    if len(reply) == 1 and reply[0] in failures:
        raise Damage(f"{failures[reply[0]]} at header LBA {location}")
    if len(reply) != 10 or reply[0] != "OK" or any(
            re.fullmatch("[0-9]{1,19}", v) is None for v in reply[1:]):
        raise RuntimeError("unrecognized response from native GPT decoder")
    size, crc, other, lo, hi, lba, count, esize, ecrc = map(int, reply[1:])
    length = count * esize
    # Guard the adapter's resource limits independently of the native process.
    if not (92 <= size <= sector and 0 < count <= MAX_PARTITIONS and
            128 <= esize <= 4096 and 0 < length <= MAX_TABLE):
        raise RuntimeError("out-of-bounds response from native GPT decoder")
    if zlib.crc32(raw[:16] + b"\0"*4 + raw[20:size]) != crc:
        raise Damage(f"GPT header CRC mismatch at LBA {location}")
    disk_guid = raw[56:72]
    entries = read(fd, lba * sector, length, disk_size)
    if zlib.crc32(entries) != ecrc:
        raise Damage(f"GPT partition-array CRC mismatch at header LBA {location}")
    return (other, lo, hi, disk_guid, count, esize, entries)

def filesystems(fd, start, length, total):
    if length < 2048:
        return False, False
    data = read(fd, start, 2048, total)
    boot = data[:512]
    bps, spc = struct.unpack_from("<HB", boot, 11)
    fat_marker = boot[82:90] == b"FAT32   " or boot[54:62] in (b"FAT16   ", b"FAT12   ")
    fat_sectors = struct.unpack_from("<H", boot, 19)[0] or struct.unpack_from("<I", boot, 32)[0]
    fat = boot[510:512] == b"\x55\xaa" and fat_marker and bps in (512, 1024, 2048, 4096) and spc in (1, 2, 4, 8, 16, 32, 64, 128) and 0 < fat_sectors * bps <= length
    sb = data[1024:2048]
    ext = False
    if sb[56:58] == b"\x53\xef":
        blocks = struct.unpack_from("<I", sb, 4)[0]
        log = struct.unpack_from("<I", sb, 24)[0]
        incompat = struct.unpack_from("<I", sb, 96)[0]
        if incompat & 0x80:
            blocks += struct.unpack_from("<I", sb, 336)[0] << 32
        ext = log <= 6 and 0 < (blocks * (1024 << log)) <= length
    return fat, ext

def partition_extents(table, count, esize, lo, hi):
    rows, identifiers = [], set()
    for i in range(count):
        item = table[i*esize:(i+1)*esize]
        type_id = uuid.UUID(bytes_le=item[:16])
        if type_id.int == 0:
            continue
        ident = item[16:32]
        if ident == bytes(16) or ident in identifiers:
            raise Damage("partition identifier is zero or duplicated")
        identifiers.add(ident)
        start, end = struct.unpack_from("<QQ", item, 32)
        if start > 9223372036854775807 or end > 9223372036854775807:
            raise Damage("partition extent exceeds the signed LBA range")
        rows.append((start, end, i+1, type_id))
    rows.sort(key=lambda row: row[0])
    wire = f"{lo}\n{hi}\n{len(rows)}\n" + "".join(
        f"{start}\n{end}\n" for start, end, _, _ in rows)
    reply = run_core(PART_CORE, wire).strip()
    if reply == "OUT_OF_RANGE":
        raise Damage("partition extent lies outside the GPT usable range or is reversed")
    if reply == "OVERLAP":
        raise Damage("partition extents overlap")
    if reply != "OK":
        raise RuntimeError("unrecognized response from native partition validator")
    return rows

def mbr_geometry(fd, sector, disk_size):
    mbr = read(fd, 0, 512, disk_size)
    entries = [mbr[i:i+16] for i in range(446,510,16)]
    protective = [record for record in entries if record[4] == 0xee]
    if mbr[510:512] != b"\x55\xaa" or len(protective) != 1:
        raise Damage("expected exactly one protective MBR partition record")
    if any(record[4] not in (0,0xee) for record in entries):
        raise Unsupported("hybrid protective MBR is outside this inspection profile")
    if any(record[4] == 0 and any(record) for record in entries):
        raise Damage("nonempty unused protective MBR record")
    row = protective[0]
    first, span = struct.unpack_from("<II", row, 8)
    last = disk_size // sector - 1
    reply = run_core(MBR_CORE, f"{last}\n{first}\n{span}\n{row[0]}\n").strip()
    if reply == "GEOMETRY":
        if first == 1 and row[0] == 0 and span != min(last,0xffffffff):
            raise Damage("protective MBR geometry: declared span differs from observed file length (possible truncation or padding)")
        raise Damage("protective MBR geometry or boot indicator is invalid")
    if reply != "OK":
        raise RuntimeError("unrecognized response from native protective MBR validator")

def inspect(fd, size, fat_candidates=None, ext_candidates=None):
    if size >= 4 and read(fd, 0, 4, size) == b"QFI\xfb":
        return 0, 0, 0, ["QCOW2 container: raw partitions aren't visible directly; not inspected."]
    detected = next((s for s in (512, 4096) if size >= s + 8 and read(fd, s, 8, size) == b"EFI PART"), None)
    if detected is None:
        raw_ext = filesystems(fd, 0, size, size)[1]
        if raw_ext:
            if ext_candidates is not None:
                ext_candidates.append((0,size))
            return 0, 0, 1, ["Raw ext-family filesystem detected, not a full GPT boot disk."]
        if size >= 512:
            mbr = read(fd, 0, 512, size)
            if mbr[510:512] == b"\x55\xaa" and any(mbr[450 + 16*i] == 0xee for i in range(4)):
                return 2, 0, 0, ["Protective MBR found but primary GPT signature is missing."]
        return 0, 0, 0, ["No supported raw GPT or ext-family filesystem signature was found."]
    sector = detected
    try:
        if size % sector:
            raise Damage("GPT image length does not end on a logical sector")
        mbr_geometry(fd, sector, size)
        last = size // sector - 1
        p = header(fd, sector, size, 1)
        b = header(fd, sector, size, last)
        if p[0] != last or b[0] != 1 or p[1:] != b[1:]:
            raise Damage("primary and backup GPT disagree")
        _, lo, hi, _, count, esize, table = p
        messages = [f"Primary and backup GPT agree; header and array CRCs match ({sector}-byte sectors)."]
        efi_slots, ext_slots = [], []
        for start, end, slot, type_id in partition_extents(table, count, esize, lo, hi):
            fat, linux = filesystems(fd, start * sector, (end-start+1)*sector, size)
            if fat and type_id == EFI:
                efi_slots.append(slot)
                if fat_candidates is not None:
                    fat_candidates.append((start*sector,(end-start+1)*sector))
            if linux:
                ext_slots.append(slot)
                if ext_candidates is not None:
                    ext_candidates.append((start*sector,(end-start+1)*sector))
            tags = ("EFI-system " if type_id == EFI else "") + ("FAT " if fat else "") + ("ext-family" if linux else "")
            messages.append(f"Partition {slot}: LBA {start}–{end}" + (f" [{tags.strip()}]" if tags.strip() else ""))
        # The first EFI witness needs an ext witness in a different GPT slot.
        # If there are two ext witnesses, one must be distinct. If the sole
        # ext witness matches the first EFI witness, a second EFI suffices.
        has_distinct_pair = bool(efi_slots and ext_slots and
                                 (efi_slots[0] != ext_slots[0] or
                                  len(efi_slots) > 1 or len(ext_slots) > 1))
        if efi_slots and ext_slots and not has_distinct_pair:
            messages.append("FAT EFI and ext-family markers must be on distinct partitions for a structural pass.")
        return 1, int(bool(efi_slots)), int(has_distinct_pair), messages
    except Unsupported as e:
        return 0, 0, 0, [str(e)]
    except Damage as e:
        return 2, 0, 0, [f"GPT structure rejected: {e}."]

def invoke(gpt, efi, ext, digest):
    result = run_core(CORE, f"{gpt}\n{efi}\n{ext}\n{digest}\n").strip()
    if result not in ("STRUCTURAL PASS", "NEEDS REVIEW", "REJECT"):
        raise RuntimeError("unrecognized verdict from Anubis")
    return result

def fingerprint(fd, size):
    h = hashlib.sha256()
    for off in range(0, size, 8 << 20):
        h.update(read(fd, off, min(8 << 20, size - off), size))
    return h.hexdigest()

@contextmanager
def opened_image(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
            raise OSError("only nonempty regular image files are supported")
        yield fd, info
    finally:
        os.close(fd)

def signature(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def require_unchanged(path, fd, initial):
    if (signature(os.fstat(fd)) != signature(initial) or
            signature(os.stat(path, follow_symlinks=False)) != signature(initial)):
        raise OSError("image changed during inspection; retry on a stopped guest or a stable copy")

def compare_images(target, target_info, source, source_info):
    if signature(target_info)[:2] == signature(source_info)[:2]:
        raise OSError("source and copy are the same file (or hard links to it)")
    span = target_info.st_size
    if span != source_info.st_size:
        return 2, None
    for offset in range(0, span, 1 << 20):
        count = min(1 << 20, span - offset)
        left = read(target, offset, count, span)
        right = read(source, offset, count, span)
        if left != right:
            first = next(i for i, (a, b) in enumerate(zip(left, right)) if a != b)
            return 2, offset + first
    return 1, None

def filesystem_summary(profile, efi_fat, ext_health):
    if profile == "standalone-ext":
        return {"checked_clean":"standalone_ext_clean", "checker_failed":"standalone_ext_failed"}.get(ext_health,"standalone_ext_unverified")
    requested = [v for v in (efi_fat, ext_health) if v != "not_requested"]
    if not requested:
        return "not_tested"
    if "checker_failed" in requested:
        return "selected_filesystem_checks_failed"
    if any(v != "checked_clean" for v in requested):
        return "selected_filesystem_checks_incomplete"
    if len(requested)==1:
        return "one_requested_check_clean"
    return "both_requested_checks_clean"

def receipt(image, *, status, notes, stat_result=None, gpt=None, pair=None, digest=0, value=None, comparison=None, build_id=None, efi_fat="not_requested", ext_health="not_requested", identity_check_requested=None, profile="gpt", profile_decision="not_assessed", container=None, ext_partitions=None):
    return {
        "schema_version": 1, "image_name": image.name, "verdict": status, "build_id": build_id,
        "profile": profile, "profile_decision": profile_decision,
        "verdict_scope": "selected inspection profile only; not proof that the VM is usable or unusable",
        "original_disposal_authorized": False,
        "logical_bytes": stat_result.st_size if stat_result is not None else None,
        "allocated_bytes": stat_result.st_blocks*512 if stat_result is not None else None,
        "checks": {
            "gpt": {None:"not_checked", 0:"not_recognized", 1:"consistent", 2:"rejected"}[gpt],
            "distinct_efi_ext_markers": ("found" if pair else "not_found") if gpt == 1 else "not_checked",
            "copy_identity": {0:"not_compared", 1:"matched", 2:"mismatch"}[digest],
            "filesystem_health": filesystem_summary(profile,efi_fat,ext_health),
            "boot": "not_tested", "restore": "not_tested",
            "application_contents": "not_tested", "efi_fat_check": efi_fat,
            "ext_check": ext_health, "identity_check_requested": identity_check_requested,
        },
        "sha256": value, "comparison": comparison, "container":container, "ext_partition_checks":ext_partitions, "notes": notes,
    }

class InputError(Exception):
    pass

class ReceiptParser(argparse.ArgumentParser):
    def error(self,message):
        if "--json" in getattr(self,"receipt_argv",sys.argv[1:]):
            raise InputError(message)
        super().error(message)

def main(argv=None):
    ap = ReceiptParser(description=__doc__)
    ap.receipt_argv = sys.argv[1:] if argv is None else argv
    ap.add_argument("image", type=Path)
    ap.add_argument("--profile", choices=("gpt","gpt-geometry","standalone-ext"), default="gpt",
                    help="gpt = EFI/ext layout; gpt-geometry = partition layout only; standalone-ext = raw ext filesystem")
    ap.add_argument("--json", action="store_true", help="emit one schema-versioned inspection receipt")
    ap.add_argument("--check-efi-fat", action="store_true", help="run native FAT checker read-only on a temporary copy of one EFI partition")
    ap.add_argument("--fsck-fat", type=Path, help="absolute path to a trusted native FAT checker")
    ap.add_argument("--check-ext", action="store_true", help="check selected ext filesystems sequentially on bounded temporary copies")
    ap.add_argument("--e2fsck", type=Path, help="absolute path to a trusted e2fsck executable")
    ap.add_argument("--ext-copy-budget-gib", type=int, help="explicit maximum logical GiB per volume and total copied (default 1 per volume/2 total; max 16384)")
    ap.add_argument("--ext-timeout-seconds", type=int, default=60, help="per-volume copy and checker deadline, max 86400 seconds")
    ap.add_argument("--ext-scratch-dir", type=Path, help="existing absolute directory for disposable scratch copies")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--expected-sha256", action="append", help="compare the image with a known full SHA-256")
    g.add_argument("--compare-to", action="append", type=Path, metavar="ORIGINAL", help="compare with the original directly, without hashing")
    g.add_argument("--fingerprint", action="count", default=0, help="read the entire image and print SHA-256")
    try:
        args = ap.parse_args(argv)
    except InputError as exc:
        print(json.dumps(receipt(Path(""),status="INVALID INPUT",notes=[str(exc)],
            efi_fat="requested_blocked" if "--check-efi-fat" in ap.receipt_argv else "not_requested",
            ext_health="requested_blocked" if "--check-ext" in ap.receipt_argv else "not_requested")))
        return 2
    args.check_ext = args.check_ext or args.profile == "standalone-ext"
    efi_fat = "requested_blocked" if args.check_efi_fat else "not_requested"
    ext_health = "requested_blocked" if args.check_ext else "not_requested"
    requested_identity = ("expected_sha256" if args.expected_sha256 else
                          "byte_for_byte" if args.compare_to else
                          "fingerprint" if args.fingerprint else None)
    invalid = None
    if len(args.expected_sha256 or [])>1 or len(args.compare_to or [])>1 or args.fingerprint>1:
        invalid = "identity-sensitive options must not be repeated"
    elif args.profile == "standalone-ext" and args.check_efi_fat:
        invalid = "EFI checking is not part of the standalone ext profile"
    elif args.expected_sha256 and not re.fullmatch("[0-9a-fA-F]{64}", args.expected_sha256[0]):
        invalid = "expected a 64-digit SHA-256"
    if invalid:
        if args.json:
            print(json.dumps(receipt(args.image,status="INVALID INPUT",notes=[invalid],
                                     efi_fat=efi_fat,ext_health=ext_health,identity_check_requested=requested_identity, profile=args.profile)))
            return 2
        ap.error(invalid)
    args.expected_sha256 = (args.expected_sha256 or [None])[0]
    args.compare_to = (args.compare_to or [None])[0]
    compare_digest = args.expected_sha256 is not None
    comparison = None
    ext_partitions = None
    try:
        if args.ext_copy_budget_gib is None:
            ext_budget=ExtBudget(seconds=args.ext_timeout_seconds,scratch_dir=args.ext_scratch_dir)
        else:
            logical=args.ext_copy_budget_gib<<30
            ext_budget=ExtBudget(per_volume=logical,total=logical,seconds=args.ext_timeout_seconds,scratch_dir=args.ext_scratch_dir)
        args.image = args.image.expanduser()
        build_id = identity()["build_id"]
        with ExitStack() as opened:
            fd, before = opened.enter_context(opened_image(args.image))
            if args.compare_to is not None:
                source_path = args.compare_to.expanduser()
                source, source_info = opened.enter_context(opened_image(source_path))
            candidates, ext_candidates = [], []
            gpt, efi, ext, report = inspect(fd, before.st_size,candidates,ext_candidates)
            container = observe_qcow2(fd,before.st_size,read)
            if container is not None:
                report.append(f"QCOW2 header: {container['header_status']}; internal structure not checked.")
            if args.check_efi_fat:
                if gpt == 1 and len(candidates) == 1:
                    start, length = candidates[0]
                    efi_fat = check_fat(fd,start,length,read,before.st_size,args.fsck_fat)
                else:
                    efi_fat = "not_checked_no_unique_efi"
                report.append(f"Independent EFI FAT check: {efi_fat} (does not check Linux filesystems).")
            if args.check_ext:
                if ext_candidates and gpt != 2:
                    tool=args.e2fsck or shutil.which("e2fsck") or (
                        "/opt/homebrew/opt/e2fsprogs/sbin/e2fsck" if os.path.exists("/opt/homebrew/opt/e2fsprogs/sbin/e2fsck") else None)
                    ext_health, rows, overflow=check_ext_candidates(fd,ext_candidates,read,before.st_size,tool,ext_budget)
                    ext_partitions={"candidates":len(ext_candidates),"checks_truncated":overflow,"budget":{"per_volume_bytes":ext_budget.per_volume,"total_copy_bytes":ext_budget.total,"per_volume_timeout_seconds":ext_budget.seconds},"volumes":rows}
                    for row in rows:
                        report.append(f"Ext volume at {row['offset_bytes']:,}: {row['status']}.")
                else:
                    ext_health="not_checked_no_unique_ext"
                report.append(f"Independent ext check: {ext_health} (does not verify application contents).")
            digest = 0
            value = None
            if args.compare_to is not None:
                digest, difference = compare_images(fd, before, source, source_info)
                comparison = {
                    "method": "byte_for_byte", "original_name": source_path.name,
                    "original_bytes": source_info.st_size, "first_different_byte": difference,
                    "reason": "match" if digest == 1 else
                        ("different_length" if difference is None else "different_byte"),
                }
                if digest == 1:
                    report.append("Copy matches original byte for byte.")
                elif difference is None:
                    report.append(f"Copy size mismatch: original {source_info.st_size:,}; copy {before.st_size:,} bytes.")
                else:
                    report.append(f"Copy differs at byte offset {difference:,} (zero-based).")
            elif compare_digest or args.fingerprint:
                value = fingerprint(fd, before.st_size)
                report.append(f"SHA-256: {value}")
                if compare_digest:
                    digest = 1 if value == args.expected_sha256.lower() else 2
                    report.append("Expected digest matched." if digest == 1 else "Expected digest MISMATCH.")
            else:
                report.append("Byte-for-byte identity not checked. Use --compare-to or --expected-sha256.")
            verdict = invoke(gpt, efi, ext, digest)
            statuses = [checker_status(value) for requested,value in
                        ((args.check_efi_fat,efi_fat),(args.check_ext,ext_health)) if requested]
            if args.profile == "standalone-ext":
                raw_ext = gpt == 0 and efi == 0 and ext == 1 and ext_candidates == [(0,before.st_size)]
                profile_decision = decide(PASSED if raw_ext else BLOCKED,
                                          FAILED if digest == 2 or gpt == 2 else PASSED,
                                          *statuses)
                verdict = {"passed": "FILESYSTEM PASS", "incomplete": "NEEDS REVIEW",
                           "failed": "REJECT"}[profile_decision]
            elif args.profile == "gpt-geometry":
                profile_decision = decide(PASSED if gpt == 1 else FAILED if gpt == 2 else NOT_TESTED,
                                          FAILED if digest == 2 else PASSED,*statuses)
                verdict = {"passed":"GPT GEOMETRY PASS","incomplete":"NEEDS REVIEW","failed":"REJECT"}[profile_decision]
            else:
                base = {"STRUCTURAL PASS":PASSED,"NEEDS REVIEW":NOT_TESTED,"REJECT":FAILED}[verdict]
                profile_decision = decide(base,*statuses)
                if verdict == "STRUCTURAL PASS" and profile_decision != "passed":
                    verdict = "NEEDS REVIEW"
            require_unchanged(args.image, fd, before)
            if args.compare_to is not None:
                require_unchanged(source_path, source, source_info)
    except (OSError, ValueError, Damage, RuntimeError, subprocess.SubprocessError) as e:
        if args.json:
            print(json.dumps(receipt(args.image, status="NEEDS REVIEW", notes=[str(e)],
                efi_fat="requested_blocked" if args.check_efi_fat else "not_requested",
                ext_health="requested_blocked" if args.check_ext else "not_requested",
                identity_check_requested=requested_identity, profile=args.profile)))
        else:
            print(f"NEEDS REVIEW: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(receipt(args.image, status=verdict, notes=report, stat_result=before,
                                 gpt=gpt, pair=ext, digest=digest, value=value, comparison=comparison, build_id=build_id, efi_fat=efi_fat,ext_health=ext_health,identity_check_requested=requested_identity, profile=args.profile, profile_decision=profile_decision, container=container,ext_partitions=ext_partitions)))
        return {"FILESYSTEM PASS":0, "STRUCTURAL PASS":0, "GPT GEOMETRY PASS":0, "NEEDS REVIEW":2, "REJECT":3}[verdict]
    print(f"{verdict} — {args.image.name!r}")
    print(f"Logical bytes: {before.st_size:,} | Allocated bytes: {before.st_blocks * 512:,}")
    for line in report:
        print("-",line)
    print("Recovery: NOT VERIFIED. This verdict applies only to the selected profile, not overall usability. Never discard the original based on this inspection.")
    return {"FILESYSTEM PASS":0, "STRUCTURAL PASS":0, "GPT GEOMETRY PASS":0, "NEEDS REVIEW":2, "REJECT":3}[verdict]

if __name__ == "__main__":
    if sys.argv[1:2] in (["bundle-manifest"], ["bundle-verify"]):
        from bundle import cli
        sys.exit(cli(sys.argv[1:]))
    if sys.argv[1:2] == ["utm-preflight"]:
        from utm_preflight import cli
        sys.exit(cli(sys.argv[1:]))
    if sys.argv[1:2] == ["linux-recovery-smoke"]:
        from linux_recovery import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["qcow-check"]:
        from qcow_check import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["linux-normal-recovery-smoke"]:
        from normal_recovery import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["linux-uefi-recovery-smoke"]:
        from uefi_recovery import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["linux-secure-boot-recovery-smoke"]:
        from secureboot_recovery import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["linux-sqlite-recovery-smoke"]:
        from app_recovery import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["linux-service-recovery-smoke"]:
        from service_recovery import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["linux-recovery-qualify"]:
        from qualify_recovery import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["linux-arm64-service-recovery-smoke"]:
        from arm_recovery import cli
        sys.exit(cli(sys.argv[2:]))
    if sys.argv[1:2] == ["linux-arm64-recovery-qualify"]:
        from qualify_recovery import arm_cli
        sys.exit(arm_cli(sys.argv[2:]))
    if sys.argv[1:2] in (["linux-bundle-recovery-qualify"], ["linux-arm64-bundle-recovery-qualify"]):
        from multidisk_recovery import cli
        from recovery_engine import SERVICE,ARM_SERVICE
        sys.exit(cli(sys.argv[2:],ARM_SERVICE if sys.argv[1].startswith("linux-arm64") else SERVICE))
    if sys.argv[1:2] in (["utm-audit"], ["utm-migration-manifest"], ["utm-migration-verify"]):
        from migration import cli
        sys.exit(cli(sys.argv[1],sys.argv[2:]))
    if sys.argv[1:2] == ["bundle-diff"]:
        from bundle_diff import cli
        sys.exit(cli(sys.argv[2:]))
    sys.exit(main())
