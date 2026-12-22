# Security and trust boundary

Image Doctor is an experimental read-only inspection utility, not a disk-repair tool or a guarantee of disaster recovery. Keep the original image stopped or use a stable snapshot. Never mount, repair or delete the sole surviving image based on an inspection verdict. Use a trusted local application installation, trusted optional tools and independently obtained fingerprints. The smoke test boots a disposable copy with networking disabled, not arbitrary untrusted guest inputs. A complete compromise of the host or toolchain is out of scope.

Please use GitHub private vulnerability reporting if available; otherwise open a minimal issue requesting a private reporting channel. Do not post credentials, personal disk contents, or exploitable details publicly. Include the release identity, expected and actual result, and a synthetic reproduction where possible.
