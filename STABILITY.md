# Image Doctor stable-scope acceptance contract

A stable label applies to this application's supported, explicitly selected
workflow. It does not mean that every virtual disk or hypervisor is covered,
or that Anubis, the Python integration, the OS, QEMU or a guest is fully proved.

## Supported contract

- Host inspection, local exact comparison, manifests, and selected dependency
  audit: native macOS ARM64, Linux x86-64 and Linux ARM64 packages; Python 3.9+.
- Disk observations: supported raw GPT (512/4096-byte sectors), recognized EFI
  FAT and ext-family volumes, standalone ext-family images, and explicitly
  pinned local QCOW2 chains in the supported feature subset. The individual
  filesystem checkers must complete; omitted, unavailable, over-budget and
  unsupported checks never mean success.
- UTM configuration version 4 **byte/dependency subset only**: local declared
  Data drive names, recognized internal QCOW2 backing files, and interpreted
  firmware fields. It is not a validator of whether UTM can load a configuration.
  External drives, unknown flags, host registry, snapshots, and unsupported
  formats remain explicitly outside scope. Aliases outside the selected paths
  cannot be ruled out. An equal copy is not a recovery certificate.
- Selected Linux trusted cloud-init recovery: explicitly pinned normal BIOS,
  UEFI and Secure Boot profiles as qualified by the recorded platform tests.
  Two-disk recovery is limited to the specified raw system GPT image and a
  separate bounded ext-family data disk, optionally materialized from a
  pinned QCOW2 chain; two pinned firmware members. No network. Guest file
  descriptors for selected data under the mount must identify the actual
  attached data device. Service response integrity is observed, not a proof
  of which code or file produced the response.
- The engine does not grant deletion authority. The original disks are
  opened read-only; external host tools and host OS are trusted. A malicious
  host, kernel, trusted tool, or explicitly trusted guest that fabricates its
  observations is outside this assurance boundary.

## Release gates

1. Exact source, component, compiler, native proof formula, installed native
   binary, package inventory and platform identity. A lock verifier checks
   stored proof records; only a fresh solver run can claim fresh verification.
2. Rebuild the five native components with the pinned Anubis/Rust toolchain
   in a clean directory, record tool identity, solver results and byte
   comparison with release cores. No Z3 fallback. Any byte difference must be
   investigated, not declared equal. Independently replay the emitted CNF
   refutations with the pinned DRAT-trim checker for all six builds, and bind
   the replay receipts to the exact archived proof objects and formula lock.
   This does not prove the source-to-CNF encoding.
3. Run all existing and new adversarial regressions on each qualified host,
   with independently checked evidence for native execution and installed
   readiness, including migration/alias checks.
4. A separate model reviews the exact source and reproduces relevant failure
   cases, then checks corrections. This is independent-model QA, not an
   external human audit; no outside human approval is required for the release.
5. Run real positive and negative two-disk Secure Boot trials on both Linux
   architectures. Verify pinned input and logical data hashes, filesystem
   health, secure boot, selected files, distinct data device, application
   response, original invariants, and ordered native decisions. Capture exact
   role/manifest/tool identities and replayable bounded protocol observations.
6. Record all limitations, no open reproduced false acceptance within the
   supported contract, exact release asset fingerprints, and successful
   downloaded readback. No claim of arbitrary VM/application recovery.

A candidate failing any required gate remains a candidate. Future formats
and hypervisor profiles require their own explicit qualification; they are
not prerequisites for this narrowly scoped stable release.
