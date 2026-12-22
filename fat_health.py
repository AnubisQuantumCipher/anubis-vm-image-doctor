"""Optional independent check of a bounded scratch copy of one EFI FAT volume."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

MAX_FAT_BYTES = 1 << 30
MIN_FREE_AFTER_COPY = 2 << 30
FAT_TIMEOUT = 30

def check_fat(fd, offset, size, reader, image_size):
    if not 0 < size <= MAX_FAT_BYTES:
        return "not_checked_budget"
    with tempfile.TemporaryDirectory(prefix="image-doctor-fat-") as root:
        if shutil.disk_usage(root).free < size + MIN_FREE_AFTER_COPY:
            return "not_checked_space"
        scratch = Path(root)/"efi-fat.img"
        with scratch.open("xb") as output:
            for index in range(0,size,1<<20):
                output.write(reader(fd,offset+index,min(1<<20,size-index),image_size))
        return check_fat_file(scratch)

def check_fat_file(scratch):
    try:
        result = subprocess.run(["/sbin/fsck_msdos","-n",str(scratch)],
                                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,check=False,timeout=FAT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return "not_checked_tool"
    return "checked_clean" if result.returncode == 0 else "checker_failed"
