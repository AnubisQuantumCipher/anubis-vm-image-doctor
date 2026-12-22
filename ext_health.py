"""Run e2fsck without repair on a size-limited, disposable filesystem copy."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass

MAX_EXT_BYTES = 1 << 30
MIN_FREE_AFTER_COPY = 2 << 30
EXT_TIMEOUT = 60
MAX_BUDGET_BYTES = 16 << 40
MAX_TIMEOUT = 86400

@dataclass(frozen=True)
class ExtBudget:
    per_volume: int = MAX_EXT_BYTES
    total: int = 2 << 30
    seconds: int = EXT_TIMEOUT
    scratch_dir: object = None

    def __post_init__(self):
        if (type(self.per_volume) is not int or type(self.total) is not int or
                not 0 < self.per_volume <= self.total <= MAX_BUDGET_BYTES or
                type(self.seconds) is not int or not 1 <= self.seconds <= MAX_TIMEOUT):
            raise ValueError("invalid ext resource budget")
        if self.scratch_dir is not None:
            root=Path(self.scratch_dir).expanduser()
            if not root.is_absolute() or not root.is_dir():
                raise ValueError("ext scratch directory must be an existing absolute directory")


def check_ext_file(path, tool, timeout=EXT_TIMEOUT):
    if tool is None:
        return "not_checked_tool"
    try:
        checker=Path(tool).expanduser()
        if not checker.is_absolute() or checker.name!="e2fsck" or not os.access(checker,os.X_OK):
            return "not_checked_tool"
        result=subprocess.run([str(checker),"-f","-n",str(path)],stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                              check=False,timeout=timeout)
    except subprocess.TimeoutExpired:
        return "not_checked_timeout"
    except (OSError,RuntimeError):
        return "not_checked_tool"
    if result.returncode == 0:
        return "checked_clean"
    # e2fsck statuses are bit flags; only an unambiguous uncorrected-error result is a completed failure.
    if result.returncode == 4:
        return "checker_failed"
    return "not_checked_operational_error"

def check_ext(fd, offset, size, reader, image_size, tool, budget=None):
    budget = budget or ExtBudget()
    if not 0<size<=budget.per_volume:
        return "not_checked_budget"
    if tool is None:
        return "not_checked_tool"
    with tempfile.TemporaryDirectory(prefix="image-doctor-ext-",dir=budget.scratch_dir) as folder:
        if shutil.disk_usage(folder).free < size + MIN_FREE_AFTER_COPY:
            return "not_checked_space"
        scratch=Path(folder)/"filesystem.img"
        deadline=time.monotonic()+budget.seconds
        with scratch.open("xb") as out:
            for index in range(0,size,1<<20):
                if time.monotonic()>=deadline:
                    return "not_checked_timeout"
                if index%(64<<20)==0 and shutil.disk_usage(folder).free<MIN_FREE_AFTER_COPY+(min(64<<20,size-index)):
                    return "not_checked_space"
                out.write(reader(fd,offset+index,min(1<<20,size-index),image_size))
        scratch.chmod(0o400)
        remaining=deadline-time.monotonic()
        if remaining<=0:
            return "not_checked_timeout"
        return check_ext_file(scratch,tool,remaining)

MAX_EXT_PARTITIONS = 8
MAX_EXT_TOTAL_COPY = 2 << 30

def check_ext_candidates(fd, candidates, reader, image_size, tool, budget=None):
    """Check selected ext volumes sequentially, with total and per-volume copy bounds."""
    budget=budget or ExtBudget()
    records=[]; spent=0
    for offset,size in candidates[:MAX_EXT_PARTITIONS]:
        if size>budget.per_volume or size>budget.total-spent:
            state="not_checked_budget"
        else:
            spent+=size
            state=check_ext(fd,offset,size,reader,image_size,tool,budget)
        records.append({"offset_bytes":offset,"length_bytes":size,"status":state})
    overflow=len(candidates)>MAX_EXT_PARTITIONS
    states=[row["status"] for row in records]
    if "checker_failed" in states:
        result="checker_failed"
    elif overflow:
        result="not_checked_budget"
    elif states and all(s=="checked_clean" for s in states):
        result="checked_clean"
    elif "not_checked_budget" in states:
        result="not_checked_budget"
    elif len(states)==1:
        result=states[0]
    elif states:
        result="not_checked_partial"
    else:
        result="not_checked_no_unique_ext"
    return result,records,overflow
