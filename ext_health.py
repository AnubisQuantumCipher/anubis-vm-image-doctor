"""Run e2fsck without repair on a size-limited, disposable filesystem copy."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile

MAX_EXT_BYTES = 1 << 30
MIN_FREE_AFTER_COPY = 2 << 30
EXT_TIMEOUT = 60

def check_ext_file(path, tool):
    if tool is None:
        return "not_checked_tool"
    try:
        checker=Path(tool).expanduser()
        if not checker.is_absolute() or checker.name!="e2fsck" or not os.access(checker,os.X_OK):
            return "not_checked_tool"
        result=subprocess.run([str(checker),"-f","-n",str(path)],stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                              check=False,timeout=EXT_TIMEOUT)
    except (OSError,RuntimeError,subprocess.TimeoutExpired):
        return "not_checked_tool"
    if result.returncode == 0:
        return "checked_clean"
    if result.returncode & 4 and result.returncode>0:
        return "checker_failed"
    return "not_checked_tool"

def check_ext(fd, offset, size, reader, image_size, tool):
    if not 0<size<=MAX_EXT_BYTES:
        return "not_checked_budget"
    if tool is None:
        return "not_checked_tool"
    with tempfile.TemporaryDirectory(prefix="image-doctor-ext-") as folder:
        if shutil.disk_usage(folder).free < size + MIN_FREE_AFTER_COPY:
            return "not_checked_space"
        scratch=Path(folder)/"filesystem.img"
        with scratch.open("xb") as out:
            for index in range(0,size,1<<20):
                out.write(reader(fd,offset+index,min(1<<20,size-index),image_size))
        scratch.chmod(0o400)
        return check_ext_file(scratch,tool)
