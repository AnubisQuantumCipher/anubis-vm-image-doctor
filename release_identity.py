"""Generate local executable integrity IDs from a fresh verified build."""
import hashlib
from platform_profile import host,check_binary
import json
from pathlib import Path

NAMES = ("image-verdict-core","gpt-header-core","gpt-partitions-core","protective-mbr-core","assurance-policy-core")
for name in NAMES:
    check_binary(Path(name).read_bytes())
native = {name:hashlib.sha256(Path(name).read_bytes()).hexdigest() for name in NAMES}
bid = hashlib.sha256(json.dumps(native,sort_keys=True).encode()).hexdigest()
output=Path("release-identity.json")
output.write_text(json.dumps({"build_id":bid,"native_sha256":native,"platform":host()},indent=2)+"\n")

output.chmod(0o644)
