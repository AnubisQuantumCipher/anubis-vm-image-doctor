#!/usr/bin/env python3
"""Replay Image Doctor's native CNF refutations without Anubis or Z3."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

CHECKER_COMMIT = "2e3b2dc0ecf938addbd779d42877b6ed69d9a985"
CHECKER_C_SHA = "d834b649f437e091597f5347f259b9f681087f89ca0844d0cee250a1a1a0c2ee"
CHECKER_ELF_SHA = "68c9571c78cc4e12bbae7120c7b34fb46dae25f94e1ec3961c5405ebea37a41e"
COUNTS = {"image_verdict": 18, "gpt_header": 71, "gpt_partitions": 12,
          "protective_mbr": 12, "assurance_policy": 22}
BUILDS = ("first", "second")
PLATFORMS = ("linux-x86_64", "linux-arm64", "macos-arm64")
META = ("manifest.json", "evidence.json", "solver.json", "environment.json", "analysis/proofs.json")
EXTS = ("smt2", "cnf", "drat")
MAX_ARCHIVE = 4 << 20
MAX_ARCHIVE_EXPANDED = 32 << 20
MAX_MEMBER = 2 << 20
MAX_LOCK = 128 << 10
MAX_CHECKER = 4 << 20
MAX_LOG = 32 << 10
MAX_MEMORY = 768 << 20
MAX_VARS = 1_000_000
MAX_ROWS = 500_000
VERIFIED_LINE = b"s VERIFIED"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_file(path, cap):
    with path.open("rb") as handle:
        info = os.fstat(handle.fileno())
        need(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= cap, f"file outside limits: {path.name}")
        value = handle.read(cap + 1)
        after = os.fstat(handle.fileno())
        need(len(value) == info.st_size <= cap and
             (after.st_size, after.st_mtime_ns, after.st_ctime_ns) ==
             (info.st_size, info.st_mtime_ns, info.st_ctime_ns), "input changed during read")
        return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def parse_json(data):
    return json.loads(data, object_pairs_hook=unique)


def must_int(got, expected, label):
    need(type(got) is int and got == expected, f"unexpected {label}")


def inventory():
    names = set()
    for label in BUILDS:
        for component, count in COUNTS.items():
            directory = f"{label}/{component}/"
            names.update(directory + filename for filename in META)
            names.update(directory + f"analysis/proofs/obligation_{index:04}.{ext}"
                         for index in range(count) for ext in EXTS)
    return names


def safe_archive(z):
    entries = z.infolist()
    expected = inventory()
    need(len(entries) == len(expected), "wrong ZIP inventory count")
    seen = set()
    expanded = 0
    for entry in entries:
        filename = entry.filename
        need(filename == entry.orig_filename and filename in expected and filename not in seen,
             "unknown, ambiguous or duplicate ZIP member")
        need(entry.create_system == 3 and stat.S_ISREG(entry.external_attr >> 16)
             and not entry.flag_bits & 1 and entry.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED),
             "unacceptable ZIP member type")
        need(0 < entry.file_size <= MAX_MEMBER and 0 < entry.compress_size <= MAX_ARCHIVE,
             "ZIP member outside limits")
        expanded += entry.file_size
        need(expanded <= MAX_ARCHIVE_EXPANDED, "ZIP expanded byte cap")
        seen.add(filename)
    need(seen == expected, "incomplete ZIP inventory")


def member(z, filename):
    info = z.getinfo(filename)
    with z.open(info) as handle:
        value = handle.read(info.file_size + 1)
    need(len(value) == info.file_size, "ZIP member length mismatch")
    return value


def clause(line, num_vars):
    # Upstream exporter produces one clause per line, no comments/deletions.
    need(re.fullmatch(rb"(?:-?[1-9][0-9]{0,6} )*0", line) is not None, "noncanonical clause")
    for literal in line.split()[:-1]:
        need(abs(int(literal)) <= num_vars, "literal exceeds DIMACS variable count")


def validate_pair(cnf, proof, index):
    need(cnf.endswith(b"\n") and proof.endswith(b"\n"), "CNF/DRAT must end in newline")
    rows = cnf.split(b"\n")
    header = re.fullmatch(rb"p cnf (0|[1-9][0-9]{0,6}) (0|[1-9][0-9]{0,6})", rows[0])
    need(header is not None, "invalid DIMACS header")
    variables, clauses = map(int, header.groups())
    need(0 <= variables <= MAX_VARS and 0 < clauses <= MAX_ROWS, "DIMACS geometry outside limits")
    need(clauses == len(rows) - 2, "DIMACS clause count mismatch")
    must_int(index["num_vars"], variables, "proof index variable count")
    must_int(index["num_clauses"], clauses, "proof index clause count")
    for line in rows[1:-1]:
        clause(line, variables)
    refutation = proof.split(b"\n")[:-1]
    need(1 <= len(refutation) <= MAX_ROWS and refutation[-1] == b"0"
         and b"0" not in refutation[:-1], "proof must terminate in a single empty clause")
    must_int(index["steps"], len(refutation), "proof index step count")
    for line in refutation:
        clause(line, variables)
    return b"0" in rows[1:-1]


def set_limits(seconds):
    resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORY, MAX_MEMORY))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_LOG, MAX_LOG))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (math.ceil(seconds), math.ceil(seconds) + 1))


def check_proof(checker, scratch, cnf, proof, seconds):
    cnf_path, proof_path, log_path = (scratch / n for n in ("formula.cnf", "certificate.drat", "checker.log"))
    for path, data in ((cnf_path, cnf), (proof_path, proof)):
        path.write_bytes(data)
    with log_path.open("wb") as log:
        process = subprocess.run([str(checker), str(cnf_path), str(proof_path), "-f", "-t",
                                  str(math.ceil(seconds))],
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log, cwd=scratch,
                                 env=ENV, check=False, timeout=seconds,
                                 preexec_fn=lambda: set_limits(seconds))
    output = read_file(log_path, MAX_LOG)
    results = [line for line in output.splitlines() if line.startswith(b"s ")]
    return process.returncode, results, output


def verdict(code, lines, output, initial_empty):
    if code == 0 and lines == [VERIFIED_LINE]:
        return "drat_trim_forward"
    # DRAT-trim's main prints VERIFIED for parseReturnValue==UNSAT but only
    # updates its return status in the nontrivial branch. Independently require
    # an actual initial empty clause as a direct UNSAT witness in this case.
    if (initial_empty and code == 1 and lines == [VERIFIED_LINE]
            and b"c trivial UNSAT" in output.splitlines()):
        return "explicit_empty_clause"
    raise ValueError(f"checker exit {code}, {lines!r}, tail {output[-350:]!r}")


def controls(checker, scratch):
    unsat = b"p cnf 2 4\n1 2 0\n1 -2 0\n-1 2 0\n-1 -2 0\n"
    sat = b"p cnf 1 1\n1 0\n"
    results = []
    for name, formula, proof, expected in (
        ("valid_nonunit_refutation", unsat, b"1 0\n0\n", (0, [VERIFIED_LINE])),
        ("explicit_empty_clause", b"p cnf 0 1\n0\n", b"0\n", (1, [VERIFIED_LINE])),
        ("invalid_empty_step_for_nonunit_formula", unsat, b"0\n", (1, [b"s NOT VERIFIED"])),
        ("false_refutation_of_satisfiable_formula", sat, b"0\n", (1, [b"s NOT VERIFIED"])),
    ):
        code, verdicts, output = check_proof(checker, scratch, formula, proof, 5)
        need((code, verdicts) == expected, f"checker control failed: {name} ({code}; {verdicts})")
        if name == "explicit_empty_clause":
            need(verdict(code, verdicts, output, True) == name, "direct CNF witness control failed")
        results.append(dict(control=name, exit_code=code, status=verdicts[0].decode(),
                            cnf_sha256=sha(formula), proof_sha256=sha(proof),
                            checker_output_sha256=sha(output)))
    return results


def component_input(z, prefix, control):
    metadata = {name: parse_json(member(z, prefix + name)) for name in META}
    source = control["source_sha256"]
    manifest, evidence = metadata["manifest.json"], metadata["evidence.json"]
    for obj in (manifest, evidence):
        need(obj["source_hash"] == source and obj["verdict"] == "PASS" and
             re.fullmatch("[0-9a-f]{64}", obj["artifact_hash"]), "producer source or verdict metadata mismatch")
    need(manifest["artifact_hash"] == evidence["artifact_hash"], "producer executable metadata mismatch")
    need(metadata["environment.json"]["z3"] == "unavailable", "producer reports Z3 as available")
    return metadata["solver.json"], metadata["analysis/proofs.json"]["obligations"], manifest["artifact_hash"]


def validate_component(z, prefix, control, count, checker, scratch, timeout, expires, result):
    solver, index, artifact = component_input(z, prefix, control)
    need(type(solver) is list and type(index) is list and len(solver) == len(index) == count,
         "component proof inventory mismatch")
    seen = {}
    records = []
    for i, (solver_row, proof_row) in enumerate(zip(solver, index)):
        stem = f"analysis/proofs/obligation_{i:04}"
        need(proof_row["smt"] == stem + ".smt2" and proof_row["cnf_dimacs"] == stem + ".cnf"
             and proof_row["proof_drat"] == stem + ".drat" and proof_row["proof"] == "rup_refutation"
             and proof_row["status"] == solver_row["status"] == "PASS"
             and proof_row["obligation"] == solver_row["name"], "proof index paths or decisions mismatch")
        smt, cnf, proof = (member(z, prefix + stem + "." + ext) for ext in EXTS)
        need(smt == solver_row["smt"].encode(), "recorded SMT object differs from solver record")
        formula_sha = sha(smt.replace(b"\r\n", b"\n"))
        need(formula_sha not in seen and control["obligations"].get(formula_sha) == solver_row["name"],
             "repeated or unlocked obligation")
        seen[formula_sha] = solver_row["name"]
        initial_empty = validate_pair(cnf, proof, proof_row)
        remaining = min(timeout, expires - time.monotonic())
        need(remaining > 0, "archive replay exceeded wall deadline")
        code, lines, output = check_proof(checker, scratch, cnf, proof, remaining)
        need(time.monotonic() < expires, "archive replay exceeded wall deadline")
        try:
            method = verdict(code, lines, output, initial_empty)
        except ValueError as error:
            raise ValueError(f"checker rejected {stem}: {error}") from error
        records.append(dict(index=i, obligation=solver_row["name"], method=method,
                            formula_sha256=formula_sha, cnf_sha256=sha(cnf), drat_sha256=sha(proof)))
        result["verified"] += 1
        result["methods"][method] += 1
    need(seen == control["obligations"], "verified obligation set differs from reviewed lock")
    return dict(artifact_sha256=artifact, verified_records=records)


def replay(args, result, scratch):
    import io
    raw = read_file(args.archive, MAX_ARCHIVE)
    result["archive_sha256"] = sha(raw)
    need(result["archive_sha256"] == args.expected_archive_sha256, "proof archive digest differs")
    lock = read_file(args.proof_lock, MAX_LOCK)
    result["proof_lock_sha256"] = sha(lock)
    expected = parse_json(lock)["components"]
    need(set(expected) == set(COUNTS), "reviewed proof lock component set mismatch")
    expires = time.monotonic() + args.archive_timeout
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        safe_archive(z)
        for label in BUILDS:
            record = result["builds"][label] = {}
            for component, count in COUNTS.items():
                name = f"{label}/{component}/"
                try:
                    record[component] = validate_component(z, name, expected[component], count,
                                                           args.checker, scratch, args.per_proof, expires, result)
                except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
                    raise ValueError(f"{name}: {error}") from error
    need(result["verified"] == 270, "did not replay all proofs")
    first, second = (result["builds"][label] for label in BUILDS)
    need(all(first[name]["artifact_sha256"] == second[name]["artifact_sha256"] for name in COUNTS),
         "producer manifests do not describe byte-identical binaries")
    result["proof_objects_equal_across_builds"] = all(first[name]["verified_records"] ==
                                                       second[name]["verified_records"] for name in COUNTS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--expected-archive-sha256")
    parser.add_argument("--proof-lock", type=Path)
    parser.add_argument("--platform", choices=PLATFORMS)
    parser.add_argument("--checker", type=Path, required=True)
    parser.add_argument("--checker-source", type=Path, required=True)
    parser.add_argument("--per-proof", type=int, choices=range(1, 31), default=10)
    parser.add_argument("--archive-timeout", type=int, choices=range(30, 601), default=120, metavar="SECONDS")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    paired = (args.archive, args.expected_archive_sha256, args.proof_lock, args.platform)
    need(not any(paired) or all(paired), "archive mode requires archive, digest, proof lock, platform")
    args.checker = args.checker.resolve(strict=True)
    args.checker_source = args.checker_source.resolve(strict=True)
    need(sha(read_file(args.checker, MAX_CHECKER)) == CHECKER_ELF_SHA and
         sha(read_file(args.checker_source, MAX_CHECKER)) == CHECKER_C_SHA, "DRAT-trim identity does not match pinned build")
    result = dict(schema=1, platform=args.platform, checker=dict(name="DRAT-trim", commit=CHECKER_COMMIT,
                    source_sha256=CHECKER_C_SHA, executable_sha256=CHECKER_ELF_SHA,
                    options=["-f"], wall_seconds_per_proof=args.per_proof), replay_script_sha256=sha(Path(__file__).read_bytes()),
                  verifier_host_architecture=os.uname().machine, scope="DIMACS CNF unsatisfiability, not source-to-CNF correctness",
                  controls=[], builds={}, verified=0, methods=dict(drat_trim_forward=0, explicit_empty_clause=0),
                  status="failed")
    try:
        with tempfile.TemporaryDirectory(prefix="image-doctor-proof-replay-") as wd:
            result["controls"] = controls(args.checker, Path(wd))
            if args.archive:
                replay(args, result, Path(wd))
        result["status"] = "passed"
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as error:
        result["error"] = str(error)
    with args.out.open("x") as handle:
        json.dump(result, handle, sort_keys=True, indent=2)
        handle.write("\n")
    print(result["status"], args.platform or "controls-only", result["verified"], "refutations")
    if result["status"] != "passed":
        print(result["error"], file=sys.stderr)
    return int(result["status"] != "passed")


if __name__ == "__main__":
    sys.exit(main())
