# Security and trust boundary

Image Doctor is a read-only inspection and selected-recovery qualification utility with a versioned supported scope, not a disk-repair tool or a guarantee of disaster recovery. Keep the original image stopped or use a stable snapshot. Never mount, repair or delete the sole surviving image based on an inspection verdict. Use a trusted local application installation, trusted optional tools and independently obtained fingerprints. The recovery profiles boot disposable copies with networking disabled and pinned inputs, not arbitrary untrusted guests. A complete compromise of the host or toolchain is out of scope.

Please use GitHub private vulnerability reporting if available; otherwise open a minimal issue requesting a private reporting channel. Do not post credentials, personal disk contents, or exploitable details publicly. Include the release identity, expected and actual result, and a synthetic reproduction where possible.
