"""Generate local executable integrity IDs from a fresh verified build."""
import hashlib
import json
from pathlib import Path

NAMES = ("image-verdict-core","gpt-header-core","gpt-partitions-core","protective-mbr-core","assurance-policy-core")
native = {name:hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in NAMES}
bid = hashlib.sha256(json.dumps(native,sort_keys=True).encode()).hexdigest()
Path("release-identity.json").write_text(json.dumps({"build_id":bid,"native_sha256":native},indent=2)+"\n")
