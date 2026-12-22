"""Optional independent check of a bounded scratch copy of one EFI FAT volume."""
from pathlib import Path
import os
import platform
import shutil
import subprocess
import tempfile

MAX_FAT_BYTES = 1 << 30
MIN_FREE_AFTER_COPY = 2 << 30
FAT_TIMEOUT = 30

def check_fat(fd, offset, size, reader, image_size, tool=None):
    if not 0 < size <= MAX_FAT_BYTES:
        return "not_checked_budget"
    with tempfile.TemporaryDirectory(prefix="image-doctor-fat-") as root:
        if shutil.disk_usage(root).free < size + MIN_FREE_AFTER_COPY:
            return "not_checked_space"
        scratch = Path(root)/"efi-fat.img"
        with scratch.open("xb") as output:
            for index in range(0,size,1<<20):
                output.write(reader(fd,offset+index,min(1<<20,size-index),image_size))
        return check_fat_file(scratch, tool)

def checker(tool=None):
    os_name = platform.system()
    names = {"Darwin": ("fsck_msdos",), "Linux": ("fsck.fat", "fsck.vfat")}.get(os_name, ())
    if not names:
        return None
    choices = [Path(tool).expanduser()] if tool is not None else [Path(base)/name for base in ("/usr/sbin", "/sbin") for name in names]
    for path in choices:
        if path.is_absolute() and path.name in names and os.access(path, os.X_OK):
            return path
    return None

def check_fat_file(scratch, tool=None):
    try:
        binary = checker(tool)
        if binary is None:
            return "not_checked_tool"
        result = subprocess.run([str(binary),"-n",str(scratch)],
                                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,check=False,timeout=FAT_TIMEOUT)
    except subprocess.TimeoutExpired:
        return "not_checked_timeout"
    except (OSError, RuntimeError):
        return "not_checked_tool"
    if result.returncode == 0:
        return "checked_clean"
    if platform.system()=="Linux":
        # dosfstools: 1 recoverable errors/internal inconsistency, 2 usage failure.
        return "checker_failed" if result.returncode == 1 else "not_checked_operational_error"
    return "checker_failed" if result.returncode>0 else "not_checked_tool"
