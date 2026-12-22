"""Bounded QCOW2 header observations; never follow external references.

Format reference: https://www.qemu.org/docs/master/interop/qcow2.html
Header inspection does not validate L1/L2 mappings, refcounts or guest data.
"""
import struct

MAGIC = b"QFI\xfb"
MAX_HEADER = 104


def observe(fd, size, reader):
    if size < 4 or reader(fd,0,4,size)!=MAGIC:
        return None
    report={"format":"qcow2","header_status":"truncated","version":None,
            "virtual_bytes":None,"cluster_bytes":None,"backing_file_present":None,
            "external_data_file_present":None,"dirty":None,"corrupt_flag":None,
            "internal_structure":"not_checked"}
    if size<8:
        return report
    raw=reader(fd,0,min(size,MAX_HEADER),size)
    version=struct.unpack_from(">I",raw,4)[0]; report["version"]=version
    if version not in (2,3):
        report["header_status"]="unsupported_version"; return report
    if len(raw)<(104 if version==3 else 72):
        return report
    backing,backing_len,bits,virtual,crypt=struct.unpack_from(">QIIQI",raw,8)
    report["virtual_bytes"]=virtual
    report["backing_file_present"]=bool(backing)
    if not 9<=bits<=21:
        report["header_status"]="unsupported_cluster_geometry"; return report
    cluster=1<<bits; report["cluster_bytes"]=cluster
    header_size=72
    if version==3:
        flags=struct.unpack_from(">Q",raw,72)[0]
        header_size=struct.unpack_from(">I",raw,100)[0]
        report.update(dirty=bool(flags&1),corrupt_flag=bool(flags&2),external_data_file_present=bool(flags&4))
        report["incompatible_features"]=flags
    else:
        report.update(dirty=False,corrupt_flag=False,external_data_file_present=False)
    if (header_size<(104 if version==3 else 72) or header_size>cluster or header_size>size
            or (backing and (not 1<=backing_len<=1023 or backing<header_size or backing+backing_len>min(cluster,size)))):
        report["header_status"]="invalid_header_bounds"; return report
    if report["corrupt_flag"]:
        report["header_status"]="corrupt_flag_set"; return report
    if backing or report["external_data_file_present"] or crypt:
        report["header_status"]="external_or_encrypted_dependency"; return report
    if version==3 and (flags & ~0x1f):
        report["header_status"]="unsupported_incompatible_features"; return report
    report["header_status"]="dirty_flag_set" if report["dirty"] else "observed"
    return report
