"""Exact platform selection; unqualified architectures fail closed."""
import json
import platform
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parent

def host():
    os_name, machine = platform.system(), platform.machine().lower()
    if os_name == "Darwin" and machine == "arm64":
        return "macos-arm64"
    if os_name == "Linux" and machine in ("x86_64", "amd64"):
        return "linux-x86_64"
    raise ValueError(f"unsupported/unqualified host: {os_name}/{machine}")

def pins(root=ROOT):
    return json.loads((root/"compiler-pins.json").read_text())[host()]

def check_binary(data):
    if host()=="linux-x86_64":
        if len(data)<64 or data[:6]!=b"\x7fELF\x02\x01" or struct.unpack_from("<H",data,18)[0]!=62:
            raise ValueError("expected native Linux x86-64 ELF64")
    elif len(data)<32 or data[:4]!=b"\xcf\xfa\xed\xfe" or struct.unpack_from("<I",data,4)[0]!=0x0100000c:
        raise ValueError("expected native macOS ARM64 Mach-O")
