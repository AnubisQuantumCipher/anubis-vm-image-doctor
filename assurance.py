"""Decision adapter. Native decisions constrain observed facts, not their provenance."""
from pathlib import Path
from native_runtime import run_core

CORE = Path(__file__).resolve().with_name("assurance-policy-core")
NOT_TESTED, PASSED, FAILED, BLOCKED, UNAVAILABLE = range(5)
LABEL = dict(enumerate(("not_tested", "passed", "failed", "blocked", "unavailable")))
RESULT = {"INCOMPLETE": NOT_TESTED, "PASS": PASSED, "FAIL": FAILED}
STAGES = ("discovered", "identified", "structure_checked", "identity_verified",
          "filesystem_checked", "restore_prepared", "guest_booted",
          "applications_verified", "original_unchanged", "recovery_verified")


def combine(a, b):
    if type(a) is not int or type(b) is not int or a not in LABEL or b not in LABEL:
        raise ValueError("invalid observation")
    reply = run_core(CORE, f"0\n{a}\n{b}\n").strip()
    if reply not in RESULT:
        raise RuntimeError("unexpected Anubis assurance decision")
    return RESULT[reply]


def decide(*observations):
    if not 1 <= len(observations) <= 9:
        raise ValueError("assurance observation count outside policy")
    accumulator = PASSED
    for observation in observations:
        accumulator = combine(accumulator, observation)
    return LABEL[accumulator].replace("not_tested", "incomplete")


def advance(current, requested, observation):
    if (type(current) is not int or type(requested) is not int
            or not 0 <= current < len(STAGES) or not 0 <= requested < len(STAGES)
            or type(observation) is not int or observation not in LABEL):
        raise ValueError("invalid recovery stage or observation")
    reply = run_core(CORE, f"1\n{current}\n{requested}\n{observation}\n").strip()
    if reply not in ("REFUSED", "ADVANCED"):
        raise RuntimeError("unexpected Anubis recovery stage decision")
    return reply == "ADVANCED"


def checker_status(value):
    if value == "checked_clean":
        return PASSED
    if value == "checker_failed":
        return FAILED
    if value == "not_requested":
        return NOT_TESTED
    if value == "not_checked_tool":
        return UNAVAILABLE
    return BLOCKED
