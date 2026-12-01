#!/usr/bin/env python3
"""Validate siem-detection-lab rules and the synthetic attack log.

Stdlib only — no Wazuh dependency. This checks the rule file is
well-formed and internally consistent, and that the synthetic log
contains the events each rule is meant to match, in chain order.

Usage:
    python3 scripts/validate_rules.py
    python3 scripts/validate_rules.py --rules rules/wazuh-rules.xml --log logs/synthetic-attack.log

Exit code 0 = all checks passed, 1 = at least one check failed.
This does NOT replace wazuh-logtest on a real Wazuh manager;
see docs/validation.md for that step.
"""

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

EXPECTED_RULES = {
    "100100": {"mitre": "T1110.001", "log_needles": ["Failed password"], "min_count": 8},
    "100101": {"mitre": "T1078", "log_needles": ["Accepted password"], "min_count": 1},
    "100102": {"mitre": "T1136.001", "log_needles": ["new user"], "min_count": 1},
    "100103": {"mitre": "T1098", "log_needles": ["to group 'sudo'", "wheel"], "min_count": 1},
    "100104": {"mitre": "T1071.001", "log_needles": ["action=deny"], "min_count": 10},
}


def check(name, ok, detail=""):
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))
    return ok


def validate_rules(path):
    results = []
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        results.append(check("rules XML is well-formed", False, str(exc)))
        return results
    results.append(check("rules XML is well-formed", True, str(path)))
    root = tree.getroot()
    rules = root.findall(".//rule")
    results.append(check("rule count is 5", len(rules) == 5, f"found {len(rules)}"))

    ids = [r.get("id") for r in rules]
    results.append(check("rule IDs are unique", len(ids) == len(set(ids)), ", ".join(ids or [])))
    in_range = all(i is not None and i.isdigit() and 100100 <= int(i) <= 100199 for i in ids)
    results.append(check("rule IDs are in range 100100-100199", in_range, ", ".join(ids or [])))
    results.append(
        check(
            "expected rule IDs present",
            set(ids) == set(EXPECTED_RULES),
            f"missing={sorted(set(EXPECTED_RULES) - set(ids))} extra={sorted(set(ids) - set(EXPECTED_RULES))}",
        )
    )

    for rule in rules:
        rid = rule.get("id") or "?"
        level = rule.get("level")
        desc = rule.findtext("description")
        mitre = rule.findtext("mitre/id")
        has_condition = any(
            rule.find(tag) is not None
            for tag in ("if_sid", "if_matched_sid", "match", "regex", "if_group")
        )
        results.append(check(f"rule {rid}: has level", level is not None and level.isdigit(), f"level={level}"))
        results.append(check(f"rule {rid}: has description", bool(desc and desc.strip()), (desc or "")[:60]))
        expected_mitre = EXPECTED_RULES.get(rid, {}).get("mitre")
        results.append(
            check(f"rule {rid}: MITRE id is {expected_mitre}", mitre == expected_mitre, f"found={mitre}")
        )
        results.append(check(f"rule {rid}: has a match condition", has_condition))
        freq = rule.get("frequency")
        if rid in ("100100", "100104"):
            results.append(check(f"rule {rid}: has frequency threshold", freq is not None, f"frequency={freq}"))
    return results


def validate_log(path):
    results = []
    text = path.read_text(encoding="utf-8")
    # Skip comment/header lines (starting with '#') — they describe the
    # chain and would otherwise match needles before the real events.
    lines = [ln for ln in text.splitlines() if not ln.startswith("#")]
    # Find first matching line index for each rule, in chain order.
    positions = {}
    for rid, spec in EXPECTED_RULES.items():
        idxs = [i for i, ln in enumerate(lines) if any(n in ln for n in spec["log_needles"])]
        positions[rid] = idxs
        results.append(
            check(
                f"log: rule {rid} pattern appears >= {spec['min_count']} time(s)",
                len(idxs) >= spec["min_count"],
                f"found {len(idxs)}",
            )
        )
    order = ["100100", "100101", "100102", "100103", "100104"]
    firsts = [positions[r][0] if positions[r] else -1 for r in order]
    in_order = all(firsts[i] < firsts[i + 1] for i in range(len(firsts) - 1)) and all(f >= 0 for f in firsts)
    results.append(check("log: attack chain is in order (brute force -> login -> new user -> sudo group -> deny burst)", in_order, f"first-line indexes={firsts}"))
    attacker = sum(1 for ln in lines if "203.0.113.50" in ln)
    results.append(check("log: attacker IP 203.0.113.50 present (RFC 5737, SYNTHETIC)", attacker > 0, f"{attacker} lines"))
    target = sum(1 for ln in lines if "192.0.2.10" in ln)
    results.append(check("log: target 192.0.2.10 present (RFC 5737, SYNTHETIC)", target > 0, f"{target} lines"))
    return results


def main():
    parser = argparse.ArgumentParser(description="Validate Wazuh rules and synthetic log.")
    here = Path(__file__).resolve().parent.parent
    parser.add_argument("--rules", default=str(here / "rules" / "wazuh-rules.xml"))
    parser.add_argument("--log", default=str(here / "logs" / "synthetic-attack.log"))
    args = parser.parse_args()

    print("siem-detection-lab validation")
    print(f"rules: {args.rules}")
    print(f"log:   {args.log}")
    print()
    results = validate_rules(Path(args.rules))
    print()
    results += validate_log(Path(args.log))
    print()
    failed = results.count(False)
    print(f"Result: {len(results) - failed}/{len(results)} checks passed.")
    if failed:
        print("FAILED — fix the rules/log and re-run.")
        return 1
    print("All checks passed. (This validates file structure and log content only — run wazuh-logtest per docs/validation.md.)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
