# Anubis VM Image Doctor

**Read-only virtual machine disk inspection, copy integrity verification and recovery evidence.**

**1.0.0 Stable (supported scope)** | Linux x86-64, Linux ARM64 and Apple silicon macOS (ARM64) | MIT application source

Image Doctor answers three separate questions: does a disk have the expected partition structure, did a transferred copy arrive byte-for-byte intact, and which recovery checks actually ran? For virtual machine migrations, backups and engineering workspaces, these questions must not be collapsed into one green checkmark.

## Capabilities

| Capability | Qualified scope |
|---|---|
| Raw disk, GPT and protective MBR validation | Independent GPT header/array CRCs, geometry and partition overlap checks |
| SHA-256 and exact copy comparison | Byte-for-byte verification, first mismatch offset and source-change detection |
| EFI FAT and Linux ext-family filesystem health | Read-only checks on bounded scratch copies; unavailable checks remain incomplete |
| QCOW2 containers and backing chains | Bounded metadata, supported local dependency chains and optional pinned QEMU consistency checks |
| Whole-VM bundle verification | Exact declared file inventory, dependency closure, changed/missing members and pinned migration manifests |
| UTM migration safety | Selected v4 configuration fields, duplicate roots, shared physical disk detection and external dependency refusal |
| Isolated Linux recovery | Qualified x86-64 BIOS, UEFI and Secure Boot; selected ARM64 Secure Boot profile |
| Selected application and data checks | Independently pinned guest file digests, Python known-answer test, qualified SQLite and loopback-service responses |
| Two-disk recovery qualification | Real x86-64 and ARM64 Secure Boot trials with separate application-data disk and QCOW2 backing chain, including negative controls |
| Isolated ARM64 PureDarwin boot challenge | Historical pinned reference image; not full application recovery |
| Readiness-checked native installation | Apple silicon macOS, Linux x86-64 and Linux ARM64; verifies the installed image and migration operations |
| Reproducible native cores and evidence | Two identical clean builds per platform, 135 locked native obligations per build, 810 independently replayed CNF refutations |

**Not a repair or deletion tool.** Arbitrary VM formats, untrusted or arbitrary guest boot, complete application recovery and maximum-scale filesystem health are not claimed. See the [stable support contract](STABILITY.md) and the [release notes](CHANGELOG.md).

## Architecture and implementation languages

`Image file → Python read-only adapter → Anubis structural/policy cores → text + JSON evidence`.

Five original **Anubis** modules enforce selected arithmetic and policy invariants: `gpt_header.anb` (binary field decoding and geometry), `gpt_partitions.anb` (partition bounds and non-overlap), `protective_mbr.anb` (protective MBR), `image_verdict.anb` (structural acceptance) and `assurance_policy.anb` (inspection/recovery acceptance and state transitions). They compile to host-native ARM64 or x86-64 executables using the Anubis compiler and pinned Rust-based toolchain. Python handles OS I/O, CRC/SHA-256, bounded comparison, external checker orchestration and JSON; Bash provides the launchers. This is a hybrid implementation, not a pure-Anubis application. See [Anubis language](https://github.com/AnubisQuantumCipher/anubis-lang).

## Quick start

Use the platform-specific reference package or compile the same source with the pinned toolchain below. Python 3.9+ is required. Linux x86-64, Linux ARM64 and macOS ARM64 use the same source and inspection CLI; packages contain the correct native cores for their host. Intel macOS is not qualified. Guest recovery commands retain their explicitly qualified host/guest scope. For the packaged application, extract the ZIP to a trusted local directory, keep all files together, and run the launcher from Terminal. Do not bypass macOS security warnings for an untrusted download. Optional e2fsck is separate. No server, account, network or API key is required for ordinary inspection.

```sh
./'VM Image Doctor.command' IMAGE --json
./'VM Image Doctor.command' COPY --compare-to ORIGINAL --json
./'VM Image Doctor.command' IMAGE --expected-sha256 SHA256 --json
./'VM Image Doctor.command' IMAGE --check-efi-fat --json
./'VM Image Doctor.command' RAW_EXT_IMAGE --check-ext --e2fsck /absolute/path/to/e2fsck --json
```

Use stopped guests or stable copies. Identity options may appear only once:
duplicate values and conflicting modes are rejected. Copy comparison rejects
hard links or the same file and checks both paths for observed changes.
Different lengths are reported separately from the first mismatched byte.
A structural pass is not recovery approval. Never discard an original solely
because a hash, filesystem inspection, or structural check passed.

## First Light installation

Run `python3 install.py --archive PACKAGE.zip --sha256 EXPECTED_DIGEST` to preview the detected platform and install destination. Add `--apply` to perform a per-user installation after validating the exact archive digest and package inventory. The installer rejects wrong-platform or mixed-architecture native binaries before executing package code, refuses existing destinations, and runs a live known-answer image inspection before reporting `ready`; it does not install privileged software or edit shell configuration. For network installation omit `--archive` and specify the same release asset digest. Choose the verified platform asset from the release page; the installer selects the filename using the detected host. A missing optional filesystem checker is reported explicitly. Linux uses `dosfstools` (`fsck.fat -n`) and `e2fsprogs` (`e2fsck -f -n`) against bounded scratch copies; macOS uses its native FAT checker and optional e2fsck. No checker runs directly on the source image.

## Real-world image checks

QCOW2 receipts identify version, virtual capacity, cluster size, flags and dependency presence from at most 104 header bytes. They never follow backing files or external data references and never imply that refcounts, allocation tables or guest data are verified. QCOW2 continues to require review even when the container download hash matches. Ext checks visit at most eight recognized volumes in sequence, with a default 1 GiB per-volume and 2 GiB total scratch-copy budget, and report each checked or blocked volume. A failed or skipped mandatory check prevents full acceptance. GPT receipts now distinguish failed, incomplete, one requested check category clean, both requested check categories clean, and not tested. It does not assert that every filesystem or application is healthy.

## What is verified

- **Anubis:** five cores cover the verdict, GPT header geometry, partition
  ranges, and protective MBR geometry. Builds require **native proofs** and
  the exact reviewed obligation lock. Neither build nor runtime needs Z3. The 135 locked obligations arise from 37 written postconditions and generated path/safety conditions; some are simple or tautological. They are not 135 independent high-level theorems. The native loop/integration behavior, Python I/O and checksum handling, emulator, external checkers and complete system remain outside the component proofs.
- **Python:** bounded read-only I/O, metadata decoding, streaming comparison,
  checksum and receipt handling, executable identity checks and limited
  optional filesystem checks. Native subprocess I/O is capped; the Python
  adapter and its host are still trusted.
- **EFI FAT and ext-family checks:** each optional checker runs non-repair mode
  against a private temporary copy, default maximum 1 GiB (larger opt-in ext budget), with a free-space reserve.
  ext uses a separately installed trusted `e2fsck` with `-f -n`; it is optional and
  not bundled. Distinct receipt states mean not requested, requested but
  blocked, unavailable/budget-limited, check reported errors, or clean.
  A raw ext image may be clean and still receive NEEDS REVIEW for not being a
  whole GPT disk. A clean filesystem does not verify application contents.

## Isolated recovery qualification

`python3 recovery_smoke.py --root /absolute/path/to/trusted/PureDarwin --expected-sha256 INDEPENDENT_DIGEST` is a separate test for the known small
`TryPureDarwin/guest/base.img` fixture. It requires an independently supplied expected source hash (not a neighboring sidecar),
copies to scratch, boots **only the copy**, and requires a fresh response
after an observed console and a successfully transmitted challenge.
The guest must report Darwin and arm64. Static or old output does not qualify.
The capture is incremental with a 256 KiB hard ceiling and 70-second observation
deadline. QEMU is configured with 3 GiB guest memory, one CPU and no networking;
individual child file growth is capped at 2 GiB, not a whole-process memory
guarantee. Scratch qualification is limited to a 2 GiB source and checks free
space. Receipts record both image hashes, the recovery script, QEMU and
firmware identities, and individual outcomes. There is a unique evidence
directory for every run. Trust the selected emulator and guest; this is a
smoke test, not remote attestation or proof against hostile firmware.

No complete guest recovery, application-content verification, or production
publisher signature is claimed. Filesystems exceeding the bounded scratch-check
profile are explicitly reported as not checked.

## Compile, qualify, seal

Run `build-native-only.sh /absolute/compiler /absolute/rust-bin /absolute/new-output`
on a qualified host with the exact platform compiler and Rust version in `compiler-pins.json` (see
`evidence/compiler-provenance.txt`). The fresh build produces the five native
cores, identity metadata, exact proof records and the regression suite. It
includes the qualification scripts but does not invent real-image results or
recreate host-specific receipts. Collect the separately run receipts, including
any failures, in a clean staging directory containing only release files.

```sh
python3 qualification.py create /absolute/staging /absolute/new.zip
python3 qualification.py verify /absolute/staging /absolute/new.zip --expected-sha256 TRUSTED_SHA256
```

The sealer normalizes ZIP timestamps, records each payload file's identity,
permissions and origin (source, build output, compiler evidence or qualification
evidence), and generates SHA256SUMS. Verification requires the archive digest
from outside the archive and checks the extracted contents. A digest shared
separately can authenticate exact bytes to that reference, not establish the
publisher's identity independently.

Two clean builds in distinct directories reproduced each of the five lowered Rust sources and native executables on all three platforms. The deterministic Cargo adapter pins generated dependency resolution, compiler, toolchain and build settings. Each build produced 135 fresh locked native solver records; an independent DRAT-trim replay verified all 810 emitted CNF refutations across the six builds. This checks unsatisfiability of the emitted CNFs, not correctness of source-to-CNF encoding or whole-program semantics. The compiler itself is pinned, not claimed independently reproducible from source. See `evidence/native-rebuild-validation.json`, `evidence/independent-proof-replay.json` and `build-adapter/README.md`.

The separate model review reproduced and retested concrete boundary failures; it is independent model QA, not external human certification.

The optional `audit_obligations.py` takes a separate Z3 executable only to
cross-check compiler-emitted formulas; it is not a product dependency.

## Supported inspection profiles

For a standalone ext image, use `--profile standalone-ext` to require the
independent ext check. **FILESYSTEM PASS** is distinct from GPT acceptance, copy
identity and recovery. The standard GPT mode and both launchers remain.
The additional native Anubis policy separately governs acceptance, and tests
permitted recovery stage transitions. The live PureDarwin smoke run invokes
the native acceptance policy; filesystem and applications are untested there,
so full recovery stays incomplete. The generic state-transition component is
tested and used by the selected Linux recovery workflows described below; it does not establish arbitrary VM restoration.

Qualification now requires all advertised sources, cores, tools, documentation,
proof records, tests, and a platform-specific recovery status receipt before it will seal. On macOS ARM64, the pinned historical PureDarwin boot receipt is checked. Both Linux architectures have clean/damaged ext tests and real selected two-disk Linux recovery evidence; macOS runs portable protocol checks, not these Linux guest trials.
It validates their presence, modes and evidence links; it cannot independently
attest that a third party actually ran the tests or generated a receipt.

Larger ext checks are opt-in: `--ext-copy-budget-gib 4 --ext-timeout-seconds 300` permits up to 4 GiB of logical scratch copies in this inspection. Choose `--ext-scratch-dir /absolute/path/to/scratch` to use an external volume. Every copy must fit the available space plus a 2 GiB reserve, with repeated reserve checks and a finite deadline for copy plus checker. The explicit maximum is 16 TiB, not a claim of maximum-scale qualification. Original files are never passed to the external checker. A blocked, failed or timed-out check cannot qualify as clean.
No GUI, unrestricted QCOW2 feature coverage, project-specific restore or backup-manager integration is
included in this supported release. The full application remains local and does not
delete or publish backups.

## General recovery acceptance checklist (not yet run)

1. Stop the source VM or freeze a supported snapshot. Keep the sole original
   untouched. Identify an independent restore destination; for this image
   budget the full logical size of the root image, plus headroom for other disks,
   snapshots and guest writes. A marketed capacity is not free space.
2. Run streaming byte comparison or compare with the trusted baseline digest
   on the stable copy. Keep the VM's disk map and required boot/config files
   with the copy. A raw ext root alone is not an independently bootable disk.
3. Qualify the large-filesystem checker separately. Run it on an isolated copy
   under explicit time and storage budgets and qualified checker resource limits. Record blocked,
   unavailable and failed separately. Use only a budget backed by real available scratch storage; never report a skipped check as a pass.
4. Boot a disposable restored set with networking disabled. Run project-specific
   checks against known-good baselines: query restored data, build a known
   software fixture, and run known-answer tests. Record each tool
   version, result and input/output identity. Never treat boot as a substitute.
5. Revalidate the original and keep the recovery receipt with the restoration
   log. This application never declares the original safe to delete.

The next destination-facing feature should be a reusable large-image
verification path with stable source identity, bounded streaming, cancellation
and progress. Do not promise resumability from offsets alone: verified chunks
must stay bound to the same stable source and destination.

## Licensing and contribution

Application source: [MIT](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md) and [security boundary](SECURITY.md). Contributions should preserve read-only source access, bounded resources, explicit checked/blocked/failed states, and regression evidence. Never promote a component proof into a claim of whole-application correctness.


## Whole-VM transfer evidence (selected scope)

With the VM shut down, declare its root disks and any required configuration,
firmware or other files. Create the manifest **outside** the selected bundle.
Retain the SHA-256 of that manifest through a separate trusted channel.

```sh
python3 doctor.py bundle-manifest /path/source-vm --disk qcow2 Data/overlay.qcow2 \
  --require config.plist --require Data/efi_vars.fd > /path/source-manifest.json
# Linux: sha256sum /path/source-manifest.json
# macOS: shasum -a 256 /path/source-manifest.json
python3 doctor.py bundle-verify /path/copied-vm \
  --manifest /path/source-manifest.json --expected-manifest-sha256 YOUR_64_HEX_DIGEST
python3 doctor.py utm-preflight /path/example.utm
```

The manifest records every regular file (including configuration and firmware)
and directory, exact byte counts, SHA-256 values, and declared raw/QCOW2 disk
dependency closure. Multiple `--disk FORMAT RELATIVE_PATH` and `--require PATH`
options are supported. Relative backing references must stay within the bundle;
absolute, remote, parent traversal, symlinks, special files, cycles, unknown
backing formats, encrypted or external-data QCOW2 features are refused. The
bounded header parser is **not** a QCOW2 refcount or mapping validator. Raw is an
explicit declaration, not a proof of a bootable disk. A manifest may omit a
dependency that is not declared or otherwise recognized; it cannot prove that
an arbitrary source configuration is complete. UTM v4 preflight reads
configured internal drive names and identifies missing files, unresolved
removable drives and recognized QCOW2 chains; it does not resolve host bookmarks,
interpret firmware/snapshot semantics, validate ASIF or infer raw encoding.
Source paths and file hashes are local evidence; do not publish private manifests.

The native Anubis assurance kernel decides the result from the adapter's
observations. A bundle pass proves matching observed inventory and declared
dependency closure under the supported profile only. Filesystem health, guest
boot and application recovery require separate checks and remain untested.
No files are modified, mounted, launched or repaired. A running VM or
concurrent writer is unsupported; use a stable offline copy or snapshot.
Resource caps: 4,096 inventory entries, 24 path components, 64 root disks,
64 backing layers, 16 TiB cumulative logical bytes and 8 MiB streaming buffer.
These are enforced policy ceilings, not tested maximum-scale claims.
See [QEMU QCOW2 format](https://www.qemu.org/docs/master/interop/qcow2.html)
and [UTM configuration architecture](https://github.com/utmapp/UTM/blob/main/Documentation/Architecture.md).

## Opt-in isolated Linux direct-kernel smoke

On Linux x86-64 only, the experimental `linux-recovery-smoke` command accepts a
trusted, pinned raw Linux cloud image and the caller's pinned matching kernel
and initrd, with a known root partition UUID. It creates a separate verified
copy, creates a fresh NoCloud seed, launches QEMU with no network or host file
shares, and checks an ordered fresh guest response and Python SHA-256
known-answer test. The original is rehashed after the guest stops. It does not
execute arbitrary commands specified by the VM configuration.

Run `python3 doctor.py linux-recovery-smoke --help` for required explicit paths,
digests and scratch budget. The caller supplies trusted QEMU, genisoimage,
firmware directory and BIOS. The cloud image must support the NoCloud data
source and serial console. The runner uses 1,536 MiB guest RAM and two virtual
CPUs, a 16 GiB image ceiling, a 2 GiB scratch reserve, a 4 MiB bounded console
and a configurable 60–900 second guest execution deadline. These are policy
bounds, not broad compatibility or maximum-scale test claims. Run only on
known trusted images: emulation is not a complete security sandbox.

Direct-kernel smoke intentionally **bypasses the VM's normal bootloader and
firmware configuration**. The test modifies only its temporary guest disk.
Its result cannot establish original bootloader behavior, filesystem integrity
or recovery of arbitrary installed applications. A Python known-answer test
does not establish that a user's projects survived. Entire-VM recovery remains
incomplete unless separate trustworthy evidence supports all required checks.

The recorded Debian 13 x86-64 smoke passed the fresh guest challenge and the Python SHA-256 known-answer test, exited zero, and preserved the public source hash. The preceding normal firmware/bootloader trial timed out after GRUB; no normal boot pass is claimed. See `evidence/linux-recovery-smoke.json`.

## Trusted-bundle QCOW2 internal consistency

For a known trusted offline bundle with a digest-pinned inventory, the opt-in
`qcow-check` command verifies the declared local backing chain again using a
stricter header-extension profile, stages every member into a private disposable
directory outside the source, verifies each byte, then invokes an explicitly
fingerprint-pinned QEMU image checker on each declared QCOW2 layer. No repair,
force-share or automatic format detection is used. It checks the staged and
source hashes again afterward, refuses external, unknown or unsupported
references, and uses Anubis assurance decisions to distinguish clean,
inconsistent and blocked outcomes. A matching manifest is not sufficient for
a consistency pass.

```sh
python3 doctor.py qcow-check /path/bundle --manifest /path/manifest.json \
  --expected-manifest-sha256 MANIFEST_DIGEST --qemu-img /absolute/path/qemu-img \
  --qemu-img-sha256 TRUSTED_TOOL_DIGEST --scratch-dir /path/separate/scratch \
  --trusted-bundle
```

QEMU is an optional externally trusted dependency; use a known installed tool,
not an arbitrary executable. The digest identifies the executable, not all of
its dynamically loaded libraries. This is **not a sandbox for hostile images**.
Default scratch copy budget 4 GiB, explicitly configurable from 1–16 GiB,
2 GiB free-space reserve, maximum 64 QCOW2 layers, cumulative external checker
deadline 5–900 seconds (default 120) and 4 MiB bounded console per invocation.
The manifest, declared chain and source/copy identity must agree before a clean
verdict. A structural/consistency check is not guest filesystem or recovery
verification. See [QEMU image checker documentation](https://www.qemu.org/docs/master/tools/qemu-img.html),
and the real Debian evidence in `evidence/qcow-check-validation.json`: both
layers of a public Ubuntu chain passed, a deliberately zeroed data refcount
failed despite matching its manifest, and a missing backing image was refused
before invoking the checker.

UTM v4 preflight now checks configured Apple Linux kernel/initrd or UEFI
variable storage, embedded Apple macOS hardware/machine identities and auxiliary
storage, plus QEMU EFI/TPM state presence. Unsupported custom QEMU arguments
block the combined preflight. It never reads host bookmarks or discloses the
embedded identity bytes; presence is not firmware validity, snapshot validity,
or a recovery verdict. The supported field names follow
[UTM Apple boot configuration](https://github.com/utmapp/UTM/blob/main/Configuration/UTMAppleConfigurationBoot.swift),
[Apple Mac platform configuration](https://github.com/utmapp/UTM/blob/main/Configuration/UTMAppleConfigurationMacPlatform.swift),
[QEMU configuration](https://github.com/utmapp/UTM/blob/main/Configuration/UTMQemuConfigurationQEMU.swift)
and [UTM package filenames](https://github.com/utmapp/UTM/blob/main/Configuration/QEMUConstant.swift).

## Opt-in normal BIOS recovery and selected guest-file verification

The Linux x86-64 `linux-normal-recovery-smoke` command is a separate profile
from direct-kernel recovery. It boots the exact verified disposable raw
disk through QEMU's supplied BIOS and the disk's own bootloader, with
no direct kernel or initrd arguments, no network devices and no host
directory sharing. The public test profile requires an offline trusted
Linux cloud-init capable guest. It adds a temporary NoCloud seed to
the disposable run, without changing the original disk, and checks a
fresh ordered guest boot response, Python SHA-256 known-answer test,
and selected guest-file byte counts and SHA-256 values against an
independently pinned manifest. The guest must shut down cleanly and the
original source is rehashed.

Run `python3 doctor.py linux-normal-recovery-smoke --help` for required
explicit input, trusted tool digests, firmware and scratch paths. The
manifest is a local JSON object with schema 1 and a files list of
`{"path":"/absolute/guest/file","bytes":123,"sha256":"64-lowercase-hex-digits"}`
records. Each path must refer to a regular non-symlink file within the guest;
no arbitrary guest shell commands are accepted. Maximum 64 manifest entries,
32 MiB per selected file, 64 MiB cumulative selected file bytes. The command
checks the root disk and tool fingerprints, limits guest console and runtime,
and requires explicitly trusted firmware and guest. It is not a security
sandbox for unknown hostile images. Tool fingerprints do not authenticate all
dynamic library or firmware dependencies.

This profile covers normal **BIOS** boot and explicitly selected files; it
does not qualify UEFI or saved-state recovery, arbitrary application behavior,
or all guest filesystems. Independent filesystem health checks remain
separate. The current release records an explicit smoke profile rather than
marking complete recovery as proven.

Public Debian 13 x86-64 evidence: the normal BIOS/GRUB trial and fresh Python test passed; an independent offline check found both requested filesystems clean before and after that separate disposable trial. The second normal-boot run verified two selected guest file digests, including the Python interpreter, then exited zero. The original public source hash matched in both trials. See `evidence/normal-boot-smoke.json`.

## Opt-in UEFI recovery with pinned OVMF flash

The Linux x86-64 `linux-uefi-recovery-smoke` profile boots a trusted, pinned
raw cloud-init guest through QEMU's Q35 machine and its normal UEFI boot
path, not a supplied kernel/initrd. It stages the exact 4 MiB split OVMF
code (3,653,632 bytes) and variable-store template (540,672 bytes) using
explicit SHA-256 pins. The code copy is read-only; only the disposable
variable-store copy can be changed. The original disk and both original
firmware inputs are fingerprinted again after execution. The guest must
report a fresh ordered UEFI observation from `/sys/firmware/efi`, a Python
SHA-256 known-answer test, and exact selected guest-file matches against
the caller's manifest. A BIOS fallback does not qualify.

Run `python3 doctor.py linux-uefi-recovery-smoke --help` for exact required
paths, digests and bounded scratch/timeout parameters. It uses the same
trusted guest-manifest limits as normal BIOS recovery. No networking,
host sharing, arbitrary guest commands, repair, persistent guest state
or personal firmware credentials are required. The caller must explicitly
trust the guest and matching OVMF/QEMU environment; the binary pins do not
authenticate all dynamic libraries or ancillary firmware files.

UEFI boot of a selected public image is not proof of Secure Boot,
arbitrary firmware/NVRAM portability, generic saved-state recovery, or
whole-application recoverability. These remain untested; full recovery
is not promoted by a smoke pass. The existing BIOS and direct-kernel
profiles remain separate and unchanged.

The public Debian 13 UEFI trial passed the fresh guest UEFI response, Python known-answer and both selected guest file checks; both pinned firmware originals and the source disk were unchanged, and the guest exited zero. Independent read-only inspection identified BOOTX64.EFI and GRUBX64.EFI. A wrong firmware-variable digest was refused before guest launch. See `evidence/uefi-boot-smoke.json`.

## Opt-in Secure Boot recovery

On trusted Linux x86-64 raw cloud-init images, the
`linux-secure-boot-recovery-smoke` profile uses pinned split OVMF Secure Boot
code and enrolled variable store, the Q35 machine with SMM, protected pflash,
and the disk's own normal bootloader. It does not supply a separate kernel.
Only the disposable variable-store and disk copies may be written. The source
image and both firmware originals are checked again after guest execution.

Guest success requires a fresh ordered UEFI observation, exact efivarfs
`SecureBoot=1` and `SetupMode=0` payloads, Python known-answer success,
selected guest-file digests and normal shutdown. Disabled, missing, stale,
duplicate or contradictory Secure Boot observations cannot pass.
Use `python3 doctor.py linux-secure-boot-recovery-smoke --help` for required
pinned inputs; use an appropriate trusted enrolled Secure Boot firmware pair,
not arbitrary keys. The same manifest, resource bounds and trusted-guest
constraints as the UEFI recovery profile apply.

This is a smoke qualification of a specific emulated signed boot chain, not
remote attestation, verification of arbitrary guest integrity, proof of
every firmware implementation, or proof that a user's original machine's
key enrollment and revocation policy were restored. It uses the
[UEFI Secure Boot variables](https://uefi.org/specs/UEFI/2.10/03_Boot_Manager.html)
and [QEMU protected UEFI variable storage](https://www.qemu.org/docs/master/devel/uefi-vars)
model. Secure Boot does not replace filesystem or application-specific checks.

The package contains the source of the harmless unsigned EFI control
(`secure_boot_control.c`). It writes a fixed marker to the emulated COM1
serial port then requests shutdown. The control is not part of the runtime
and never runs on your host. Qualified evidence requires the *same* unsigned
fixture to execute in the non-Secure-Boot comparison and be explicitly
refused under the Secure Boot firmware, rather than inferring rejection from
a timeout alone. It may be rebuilt with GNU-EFI, GCC/binutils and the
`.text .sdata .data .rodata .dynamic .dynsym .rel .rela .reloc` PE sections.
The local test fixture is isolated, no networking, no personal firmware or
data, and no host directories are shared.

The real public Debian 13 signed boot passed; its guest reported SecureBoot enabled and SetupMode disabled, matched both selected guest files, and shut down normally. The unsigned fixture had no signature table; it emitted its execution marker and exited zero with Secure Boot off, but enrolled firmware reported Access Denied with no execution marker. The bounded timeout stopped the denied-boot firmware menu. Source and original firmware digests remained unchanged. See `evidence/secure-boot-smoke.json`.

## Application-level SQLite recovery

The opt-in Linux x86-64 `linux-sqlite-recovery-smoke` profile extends the
trusted Secure Boot QEMU recovery flow with a separately digest-pinned
declarative SQLite application manifest. The database must already exist
in the verified source disk; the runner does not create, repair, migrate or
modify the database in the restored guest. It validates the selected database
byte count and SHA-256, refuses unresolved WAL/SHM/journal companions,
deserializes the pinned rollback-journal-mode bytes into an in-memory SQLite
connection, and checks `PRAGMA integrity_check(1)` plus bounded deterministic
SELECT results. Guest query-only and trusted-schema-off settings are checked.
The guest needs Python with SQLite deserialize support.

The SQLite manifest uses schema 1, a `database` object with absolute guest
`path`, `bytes`, `sha256`, and one to eight `checks` objects with:
`table` (ordinary table identifier), `columns` (1–16 distinct identifier
strings), `expected_rows` (0–128), and `expected_sha256` (digest of the compact
ASCII JSON array of ordered result rows). The runner generates SQL from
validated identifiers; no user SQL or arbitrary guest commands are executed.
All selected columns are ordered with BINARY collation. Integers, text and
NULL are supported; BLOB/float results and views are refused or blocked. The
expectation must be established independently before recovery. Maximum database
size 32 MiB, cell length 4096 characters, encoded result budget 64 KiB, and
SQLite VM progress budget per check suite. These are limits, not tested maximum
workloads. The trusted guest and isolated emulation assumptions remain.

Use `python3 doctor.py linux-sqlite-recovery-smoke --help` for required paths
and pins, including `--sqlite-manifest` and `--sqlite-manifest-sha256`.
An explicit wrong query result fails Anubis's native assurance decision even
if guest boot, file fingerprints, Secure Boot and Python checks pass. Recovery
of arbitrary application behavior, live WAL-mode databases, network services,
and complete VM recovery remains unverified.

Reference: [Python SQLite interface](https://docs.python.org/3/library/sqlite3.html)
and [SQLite integrity_check/query_only/trusted_schema](https://www.sqlite.org/pragma.html).

## Review hardening and evidence interpretation

REJECT means the specified **inspection profile** failed, never that a disk
is unrecoverable or should be discarded. A mismatched protective MBR span
can reflect truncation or padding. Some otherwise usable published images
use layouts outside this strict profile; do not normalize or repair the
original. For Windows, macOS, and other GPT layouts lacking EFI/ext marker
pairs, use --profile gpt-geometry to evaluate partition geometry alone. A
GPT GEOMETRY PASS does not imply filesystem or operating system integrity.

A combined e2fsck error/operational status is incomplete, not a conclusive
filesystem failure; FAT timeouts are explicitly distinguished from missing
tools. Inspect the actual receipt states. The bundle-diff command compares
a destination to the same digest-pinned manifest and identifies bounded
samples/counts of missing, extra or changed files. Strict bundle identity
intentionally treats extra Finder metadata such as .DS_Store as a difference;
it never silently ignores or deletes files.

The archived public real-image receipts were generated against the specific
Linux native build identified in evidence/real-image-build-reference.json.
The package gate recomputes that native build ID from its recorded executable
hashes, locks the shared Anubis source hashes, checks recorded real-image
receipt build IDs, and on Linux checks against the packaged native executables.
Mac packages have a distinct native build ID and carry the historical Linux
evidence explicitly as cross-platform reference, not as Mac execution.
These receipts are self-produced test records; internal consistency and
file hashes do not constitute independent third-party reproduction.

The historical PureDarwin receipt retains the exact older runner source as
a non-executable evidence file. The current runner requires an explicit
independent digest; earlier boot evidence does not by itself test the changed
input adapter. The regression suite tests the new independent pin.

Real application evidence: a public Debian disk copy was prepared offline with a synthetic SQLite ledger. Both selected EFI/ext checks passed. The Secure Boot guest matched the pre-existing database bytes, integrity and query digest; the identical source and deliberately incorrect expected query digest caused a second recovery to fail despite a successful guest boot and matching selected files. Both original fixture and base source hashes were preserved. See evidence/sqlite-recovery-smoke.json.


### Shared Linux normal-boot recovery engine

BIOS, UEFI, Secure Boot and SQLite recovery use the same host execution
engine: one bounded staging, seed-generation, tool pinning, guest launch,
source recheck and native assurance decision path. Profile-specific guest
observations remain distinct; no profile grants arbitrary recovery or
original-disposal authority. The legacy direct-kernel runner remains a
separate CLI (it shares the low-level staging and bounded guest process
helpers). Source and firmware checks run even on seed or guest failure.
Prior v0.3.6 runner sources are archived alongside their historical receipts;
the new shared execution receipt binds the actual current source hashes
and independently executed profile results. These historical BIOS, UEFI and
SQLite runs qualify x86-64; the ARM64 Secure Boot service and unified recovery
profiles are separately qualified below. The macOS suite exercises portable protocol
and refusal tests. Neither refactoring nor regression tests establish
whole-system formal correctness.


### Linux ARM64 platform qualification

The ARM64 Linux package is built and tested on a real Debian ARM64 guest
running on Apple Silicon hardware through hardware-assisted virtualization.
It uses ELF64 AArch64 native Anubis cores, the pinned compiler source revision
and native verifier without Z3; it is not the macOS Mach-O package.
The complete portable regression suite and real Linux filesystem controls
run on that guest. Linux ARM64 qualification covers inspection, identity,
container and bundle checks, installation readiness, and the selected
ARM64 Secure Boot service recovery profile described below. The
evidence records the tested Debian version and the public disk fixture.
Other ARM64 distributions, including Omarchy, require their own install
validation; generic platform selection does not establish distribution support.


### Systemd loopback service recovery

The opt-in `linux-service-recovery-smoke` profile extends the same pinned
Secure Boot Linux x86-64 recovery workflow to a pre-existing service. Supply
all the regular Secure Boot profile arguments, plus `--service-manifest FILE`
and `--service-manifest-sha256 DIGEST`. The manifest schema is:

```json
{
  "schema": 1,
  "unit": "example.service",
  "port": 18672,
  "checks": [
    {"path": "/health", "bytes": 18, "sha256": "<independent 64-hex SHA-256>"}
  ]
}
```

The required SHA-256 values and lengths must be obtained from a trusted
reference, not from the candidate under test. Include the service executable,
unit and critical data files in the separately pinned guest-file manifest.
The guest probe observes a running systemd service, requires its stable main
PID to own the exact IPv4 loopback TCP listener, and compares the exact
HTTP 200 response bodies of one to four declared endpoints. The probe never
starts, restarts or changes the service; the service must already be enabled
in the restored VM. It can only perform GET on 127.0.0.1, ports 1024–65535;
external hosts, redirects, ambiguous lengths, unsupported encodings and
unbounded bodies are refused. Maximum response body is 64 KiB and the entire
probe has a 25-second deadline. Network hardware remains disabled in the VM.

A real fixture is a systemd-managed, unprivileged local JSON service persisted
in a disposable copy of the public Debian disk, reading the offline-created
SQLite ledger. Both service source and unit are pinned alongside its database
and selected guest files. The positive test checks health and exact ledger
data; the wrong expected ledger hash must fail even if the service starts
and the restored disk matches. This is evidence of those specified service
operations, not a general proof that any application, all its data, or an
entire recovery environment is healthy. Linux ARM64 uses the separately qualified ARM64 guest profile below; macOS runs portable protocol checks but does not execute this Linux guest profile.


### Unified selected recovery qualification

Use `python3 doctor.py linux-recovery-qualify --help` on Linux x86-64.
This command takes every argument of `linux-service-recovery-smoke` plus
explicit `--fsck-fat`, `--e2fsck`, and optional
`--ext-copy-budget-gib` (1–16 GiB, default 4) and
`--ext-timeout-seconds` (1–900, default 180). The selected raw guest
image must be stable and its SHA-256 independently pinned.

It checks that pin before inspection, verifies the GPT layout and selected
EFI FAT/ext filesystems, validates the original identity, stages an
independently hashed disposable copy, boots it with pinned Secure Boot
firmware and no NIC, verifies selected guest files and the specified live
systemd service/response data, and finally rechecks the original fingerprint
and file identity. **No guest launch occurs if a required preflight check
fails or remains incomplete.** Anubis's native assurance decision and
ordered transition kernel govern the final selected-profile decision.

One JSON receipt contains the nested inspection and guest evidence, the
status of each required stage, last verified stage, source identity and
whether a guest launch was attempted. Exit 0 means the selected profile
passed; 3 means a required check failed; 2 means evidence was incomplete
or the necessary environment was unavailable. A passed selected
qualification deliberately leaves `full_recovery_policy` incomplete and
`original_disposal_authorized` false. It does not establish arbitrary
application recovery or authorize removal of an original. This specific unified command is qualified on Linux x86-64. The separate
ARM64 command below uses the same native policy with ARM-specific firmware
and guest response validation.


### ARM64 Linux unified guest recovery

On a qualified ARM64 Linux host use
`python3 doctor.py linux-arm64-recovery-qualify --help`. The command uses
the same independent source and manifest pins, filesystem budgets, verified
disposable-copy rules, service checks and Anubis state transitions as the x86
profile, with explicit `--aavmf-code`, `--aavmf-code-sha256`,
`--aavmf-vars`, and `--aavmf-vars-sha256` in place of the x86 OVMF flags.
The qualified layout is a pair of 64 MiB AAVMF flash images with enrolled
Secure Boot keys, a QEMU ARM virt machine with a read-only NoCloud seed,
no network device, and the ARM ttyAMA0 serial console. The guest must
return a fresh, ordered `Linux aarch64` response; the x86 response cannot
qualify it. The narrower `linux-arm64-service-recovery-smoke` uses the same
ARM-specific boot adapter without the unified filesystem preflight.
The new evidence distinguishes the ARM guest from the existing x86 and
PureDarwin records. Hardware-assisted virtualization of the outer
Debian ARM64 lab and TCG execution of the nested ARM64 guest are separate
facts. This is Debian-specific selected service evidence, not a claim of
Omarchy distribution qualification, arbitrary recovery, or native
nested acceleration.

## Migration safety and selected two-disk recovery

The UTM migration commands are read-only and support the explicitly interpreted
UTM configuration version 4 subset. They do not query UTM's host registry,
discover other VMs automatically, interpret snapshots or custom QEMU arguments,
or infer that a raw-looking member has a healthy filesystem.

```sh
python3 doctor.py utm-audit /path/first.utm /path/second.utm
python3 doctor.py utm-migration-manifest /path/first.utm > source-manifest.json
sha256sum source-manifest.json  # macOS: shasum -a 256 source-manifest.json
python3 doctor.py utm-migration-verify /path/copied.utm --manifest source-manifest.json --expected-manifest-sha256 <independently-retained-sha256>
```

An audit compares physical file identities (device and inode) across up to 16
explicitly selected bundles, reports repeated roots, hardlinked members and
duplicate configured drive slots, and checks declared boot resources. Separate
copies with identical contents are not physical aliases. Unselected paths,
external drives, snapshots, unsupported metadata and hardlinks outside the
selected scope are not cleared. Symlinks are refused; no deletion is authorized.
An inventory mismatch is reported with missing, changed and extra members even
if a required dependency is absent.

Migration capture derives disk slots and required firmware from supported
configuration, hashes every file and follows only bounded internal QCOW2
backing references. Keep the manifest digest independently before transfer.
A matching result means exact declared bundle identity, not recoverability.

The opt-in `linux-bundle-recovery-qualify` (Linux x86-64) and
`linux-arm64-bundle-recovery-qualify` (Linux ARM64) commands add a narrowly qualified
two-disk service profile. Bundle layout: `system.raw`, either
`data/disk.raw` or `data/disk.qcow2` (with explicitly declared internal backing
files under `data/`), and `firmware/code.fd` and `firmware/vars.fd`. The
bundle manifest must declare both disks and require both firmware members.
The primary system disk must meet the GPT EFI/ext profile; the separate
data disk must be standalone ext4-family media (maximum logical 1 GiB).
All input file hashes and firmware are pinned; QCOW2 layers are checked with
a pinned qemu-img and materialized to an independently pinned logical raw
disk on disposable storage. A trusted Linux cloud-init image must mount the
data device at `/var/lib/image-doctor-data` and a selected file manifest must
include application data under that path. The fresh guest probe requires
a distinct mounted block device identified as `virtio-doctor-data`, plus
the existing Secure Boot, file, and service observations.

Use `python3 doctor.py linux-bundle-recovery-qualify --help` for all required
parameters. It uses the same separately pinned guest file manifest, service
manifest, firmware, QEMU and seed tool as the single-disk qualification
command, plus the complete bundle manifest/pin, data member/logical pin,
qemu-img/pin, FAT and ext checker pins, and a bounded bundle verification deadline. Scratch must be outside the source bundle, and no source
files are written. A positive receipt is a selected two-disk recovery result;
not an arbitrary VM recovery claim, and never permission to delete an original.

### Why these checks matter

The migration checks address documented failure modes: a duplicate UTM entry
that references the same on-disk VM ([UTM #7533](https://github.com/utmapp/UTM/issues/7533)),
and a moved VM retaining a stale image path
([UTM #6908](https://github.com/utmapp/UTM/issues/6908)).
The audit intentionally reports observed aliases only within the supplied
paths; it cannot establish what UTM's GUI or another process references.
For QCOW2, the backing chain and external-data restrictions follow the
[QEMU format specification](https://github.com/qemu/qemu/blob/master/docs/interop/qcow2.rst);
the separate checker runs without repair.

### Reference two-disk lab

The reference fixture starts from checksum-verified public Debian cloud disks.
The OS fixture has the existing read-only loopback service, with its SQLite
database relocated to the secondary ext4 volume. The data disk's fixed UUID
is declared in the guest's fstab, and the service's unit specifies
`RequiresMountsFor=/var/lib/image-doctor-data`. The host pins the separate
filesystem's logical raw bytes, a QCOW2 overlay and its raw backing file,
the system disk and both firmware blobs. The guest's five selected file
hashes and two known service response hashes are independently pinned.
The controls change only the expected ledger hash, remove a backing member,
or give an incorrect manifest SHA-256. Source and firmware files are
rechecked independently before and after the lab. Both the successful
selected profile and refusal paths are recorded; this is not an arbitrary
UTM boot or snapshot-restore claim.

See [STABILITY.md](STABILITY.md) for the explicit supported contract and release gates.
