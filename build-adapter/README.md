# Image Doctor reproducible native Cargo adapter

This is a build-time experiment for Anubis VM Image Doctor, not part of its runtime.
It targets Anubis revision `b5c241250317fa7ecb1c30a2c004bff3a3ef9606` and its
[generated Cargo project](https://github.com/AnubisQuantumCipher/anubis-lang/blob/b5c241250317fa7ecb1c30a2c004bff3a3ef9606/compiler/src/backends/run.rs).
Do not claim equality with historical release binaries. The pinned upstream compiler
uses process ID, wall-clock time and a counter in its generated Rust **crate name**.
That name occurs in symbols of archived artifacts. The adapter replaces that name
**only in the Cargo manifest**; it does not edit emitted Rust or the Anubis verifier.

## Current verification boundary

- **Tested:** 16 focused tests using a harmless local Cargo stand-in. They verify
  argument validation, narrow Cargo-generated v4 lock parsing, no inherited user-Cargo or Rust overrides, offline/frozen
  invocation construction, fresh artifact creation, and evidence hashes.
- **Not tested:** compiling through the real adapter with the pinned toolchain and
  a reviewed generated lock/vendor snapshot. No vendored crates or production lock
  are bundled by this scratch deliverable. Do not promote a release based on these
  stand-in tests alone.
- **Not claimed:** correctness of Cargo, Rust, linkers, the pinned compiler, or
  proof soundness for the whole application; compatibility with any upstream commit
  other than the named one; byte identity across architectures or operating systems.

The wrapper is deliberately not a general Cargo replacement. It accepts only
`--version` and the exact upstream `build --release --quiet --offline`
request in a private scratch directory whose project name and manifest match the
pinned compiler. It uses a fixed `image_doctor_core` crate, passes the emitted Rust
unchanged to real Cargo, and places the resulting executable at the unique name
the compiler expects. The upstream caller still owns its native verification and
evidence generation. Cargo uses a clean home, fixed linker and `--frozen` over a
vendored source tree; no user Cargo config or Rust/Cargo overrides are imported.
Every build uses a private, fresh canonical project and target, then removes them.
Keep the pinned SDK/system inputs on the build machine; the wrapper itself is not
a sandbox.

## Prepare canonical Cargo inputs once

1. Verify the exact Anubis compiler source revision and checked-in compiler lock;
   build it with its documented pinned toolchain
   (`nightly-2026-05-10`, `--locked --release --no-default-features -p anubis`).
   Record actual compiler, rustc, Cargo, linker, Python, SDK and base system
   identities. If the compiler hash differs from the historical build pin, treat
   it as a new compiler identity and requalify; do not silently change the pin.
2. In a separate dependency-acquisition workspace with approval for network use,
   materialize the canonical template from the adapter. Use the pinned Cargo to
   resolve it **once**, review the resulting exact versions, registry checksums
   and licenses, then vendor and verify those sources. These commands run on the
   preparation machine only (not in the frozen rebuild):

   ```sh
   mkdir -p "$lockprep/src"
   "$python" - "$adapter/deterministic_cargo.py" "$lockprep/Cargo.toml" <<'PY'
   import runpy, sys
   from pathlib import Path
   d = runpy.run_path(sys.argv[1])
   Path(sys.argv[2]).write_bytes(d["TEMPLATE"].replace("@NAME@", d["NAME"]).encode())
   PY
   printf 'fn main() {}\n' > "$lockprep/src/main.rs"
   (cd "$lockprep"; "$cargo" generate-lockfile; "$cargo" vendor --locked "$vendor")
   ```

   Treat the canonical `Cargo.toml`, generated `Cargo.lock`, reviewed vendor
   manifest, each crate's checksum data, build images or OS toolchain packages,
   and adapter hashes as controlled inputs. Preserve a verified archive/digest of
   the vendor tree; the adapter validates the **lock file** against its supplied
   expected digest, not the vendor archive's provenance. Cargo checks the lock
   and vendored crate checksums when building. The root Anubis compiler Cargo.lock
   and the generated capsule Cargo.lock are **not interchangeable**.
3. Freeze all inputs. Compare every input against its reviewed expected digest
   before a rebuild. Taking a fresh digest of an untrusted file and treating it
   as the expected value does not pin anything.

## Run a clean Image Doctor native build

Use canonical absolute paths, Python 3.9+, real toolchain binaries (not rustup
forwarders), the verified vendor snapshot and the reviewed lock. Create private
mode-0700 directories using `mktemp -d` under an approved persistent scratch
volume. On macOS, use physical paths (e.g. `pwd -P`) rather than `/var` aliases
and specify a fixed SDK with `IMAGE_DOCTOR_NATIVE_SDKROOT`, the reviewed hash of
its `SDKSettings.json` in `IMAGE_DOCTOR_NATIVE_SDK_SETTINGS_SHA256`, and the
deployment version in `IMAGE_DOCTOR_NATIVE_MACOS_MIN`. Pin the **whole** SDK and
developer-tools build outside this check (the settings digest identifies but does
not authenticate the SDK tree). For release work, qualify macOS separately with
that SDK and deployment/linker baseline. On macOS, an already-installed
`/usr/bin/python3` reporting Python 3.9 or newer can identify the available
interpreter. If it launches a Python in Apple Command Line Tools rather than
being the actual interpreter, use the path reported by that Python, not the
launcher. For example:

```sh
python="$(/usr/bin/python3 -I -c 'import os,sys; assert sys.version_info >= (3,9); print(os.path.realpath(sys.executable))')"
"$python" --version
```

For all configured path variables, obtain physical paths before supplying
expected pins. In particular, use `/private/tmp` if `/tmp` is an alias.

```sh
umask 077
lab="$(mktemp -d /absolute/scratch/image-doctor-repro.XXXXXX)"
mkdir -m 700 "$lab"/tmp "$lab"/work "$lab"/reports "$lab"/handoff "$lab"/bin
cp "$adapter/cargo" "$lab/bin/cargo"
ln -s "$rustc" "$lab/bin/rustc"  # historical build script checks the version through this path
export IMAGE_DOCTOR_NATIVE_PYTHON="$python"
export IMAGE_DOCTOR_NATIVE_PYTHON_SHA256="$reviewed_python_sha"
export IMAGE_DOCTOR_NATIVE_ADAPTER="$adapter/deterministic_cargo.py"
export IMAGE_DOCTOR_NATIVE_REAL_CARGO="$cargo" IMAGE_DOCTOR_NATIVE_RUSTC="$rustc"
export IMAGE_DOCTOR_NATIVE_LINKER="$linker" IMAGE_DOCTOR_NATIVE_LOCK="$lockfile"
export IMAGE_DOCTOR_NATIVE_VENDOR="$vendor"
export IMAGE_DOCTOR_NATIVE_CARGO_SHA256="$reviewed_cargo_sha"
export IMAGE_DOCTOR_NATIVE_RUSTC_SHA256="$reviewed_rustc_sha"
export IMAGE_DOCTOR_NATIVE_LINKER_SHA256="$reviewed_linker_sha"
export IMAGE_DOCTOR_NATIVE_LOCK_SHA256="$reviewed_lock_sha"
export IMAGE_DOCTOR_NATIVE_TMP="$lab/tmp" TMPDIR="$lab/tmp"
export IMAGE_DOCTOR_NATIVE_WORK="$lab/work" IMAGE_DOCTOR_NATIVE_REPORTS="$lab/reports"
export ANUBIS_RUN_CARGO_TARGET_DIR="$lab/handoff" CARGO_NET_OFFLINE=true
bash "$image_doctor/build-native-only.sh" "$verified_anubis" "$lab/bin" "$lab/out"
```

The current Image Doctor build script restricts PATH to its second argument and
OS directories, so the copied shell entrypoint shadows Cargo only for this build.
Use approved tool/version paths from the exact shell/environment that will build.
Provision the requisite linker/OS tools and SDK locally; the adapter does not
install anything. Keep the per-build directories from one build separate from
the next, and do not run against a historical release stage in place.

## Prove what was reproduced

1. For each of the five Anubis sources, match **exactly one** adapter record
   to the compiler's `build-<stem>/anubis_out` and copied `*-core` by
   executable SHA-256. Match `lowered_rust_sha256` separately to the compiler's
   saved `build-<stem>/anubis_out.rs`. Refuse missing, extra, or reused records.
2. Preserve the compiler-generated raw evidence bundle for each core. Verify that
   the upstream evidence's native executable hash matches the adapter-installed
   executable and that the recorded solver formulas and results match the
   reviewed proof lock. Ensure required native proofs were actually run in this
   rebuild. Do not substitute historical solver records, a successful exit from
   the adapter, or a binary copied from a previous build.
3. Build in two clean locations with distinct absolute paths and independent
   scratch/Cargo homes from the same controlled inputs. Compare the five emitted
   Rust hashes and native executable hashes by core. If they differ, report the
   first mismatching boundary. Times/paths in compiler receipts may legitimately
   differ even if core hashes match; do not claim reproducible ZIPs or raw receipts
   until separately tested. To claim independent reproduction, have another
   isolated build operator/environment execute the same procedure.
4. For every claimed platform, also run the existing runtime regression and
   installer gate against the new bytes. Publish the exact mismatch or limitation
   if a platform's native binary hashes do not match. Do not infer ARM64/macOS
   reproducibility from Linux x86-64.

Run the wrapper's stand-in checks with:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B test_adapter.py
```

## Replay the emitted proof certificates independently

The application archives fresh solver output from both clean builds in
`evidence/native-proof-objects.zip`. The separate checker is DRAT-trim,
source commit `2e3b2dc0ecf938addbd779d42877b6ed69d9a985` from
https://github.com/marijnheule/drat-trim. The release replay script pins that
source and the independently built Linux x86-64 checker executable. Verify
the source and executable digests recorded in the independent proof receipt.
On the qualified verifier host, run:

```sh
python3 -B build-adapter/replay.py --checker /absolute/drat-trim \
  --checker-source /absolute/drat-trim.c \
  --archive evidence/native-proof-objects.zip \
  --expected-archive-sha256 TRUSTED_ARCHIVE_SHA256 \
  --proof-lock proof-lock.json --platform linux-x86_64 \
  --out /absolute/new-replay.json
```

For another package, use its platform label; formulas are locked identically
across platforms, and the release's independent checker ran all three archives
on Linux x86-64. The checker establishes unsatisfiability of emitted CNFs, not
the soundness of Anubis source-to-CNF translation.
