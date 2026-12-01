# siem-detection-lab

Custom Wazuh detection rules mapped to MITRE ATT&CK, with a synthetic attack-chain log and a wazuh-logtest validation guide.

Repo description: Custom Wazuh detection rules mapped to MITRE ATT&CK, with a synthetic attack-chain log and a wazuh-logtest validation guide.

GitHub topics: siem, wazuh, mitre-attack, detection-rules, soc

## Objective

Write five custom Wazuh rules for a Linux and FortiGate lab, each mapped
to a MITRE ATT&CK technique, and prove they fire in order against one
synthetic attack chain: SSH brute force, then a successful login, then a
new local user, then a sudo group change, then a FortiGate deny burst.

## Tools

- Wazuh (manager + `wazuh-logtest`) — for the real validation step
- Linux (sshd / useradd / usermod log sources)
- FortiGate (deny log source)
- Python 3 (stdlib only) — for the structural validator
- MITRE ATT&CK (lab mappings)

## Architecture

```
Attacker (SYNTHETIC)                Lab host / FortiGate
203.0.113.50 (RFC 5737)              192.0.2.10 (RFC 5737)
  |                                   |
  |  8x Failed password (sshd)        |  rule 100100  T1110.001
  |  Accepted password (sshd)         |  rule 100101  T1078
  |  useradd new user                 |  rule 100102  T1136.001
  |  usermod -> sudo group            |  rule 100103  T1098
  |  10x action=deny (FortiGate)      |  rule 100104  T1071.001
  |                                   |
  +---- logs/synthetic-attack.log ----+--> scripts/validate_rules.py
                                           (structure + order check)
                                           |
                                           +--> docs/validation.md
                                                (wazuh-logtest template)
```

All IPs in the sample log are RFC 5737 documentation addresses.
The log is SYNTHETIC — it is not a real incident log.

## How to run

```bash
# 1. Structural validation (no Wazuh needed, stdlib only)
python3 scripts/validate_rules.py

# 2. Real validation on a Wazuh manager (see docs/validation.md)
#    Copy rules/wazuh-rules.xml into the manager's local rules file,
#    restart/reload the manager, then feed lines from
#    logs/synthetic-attack.log to wazuh-logtest one at a time.
#    Record the output in docs/validation.md.
```

## How it was validated

- `python3 scripts/validate_rules.py` was run by the builder in this
  environment: **35/35 checks passed, exit code 0**. It verified the
  XML is well-formed, the 5 rule IDs are unique and in range
  100100–100199, each rule has a level, description, MITRE id and
  match condition, and the synthetic log contains each rule's
  pattern in chain order.
- `wazuh-logtest` was NOT run here — there is no Wazuh manager in
  this environment. Run it yourself per `docs/validation.md` and
  paste the real output there. Do not treat the structural check as
  proof the rules fire in Wazuh.

## Limitations

- The rules were written against the synthetic log, not against
  production log volume or format variations. Real sshd/FortiGate
  log formats differ by version and configuration.
- Rule 100101 (successful login after brute force) depends on rule
  100100 having fired for the same source; if the brute-force
  window (120s) expires first, it will not fire.
- The FortiGate deny-burst MITRE mapping (T1071.001) is a lab
  mapping, not a vendor-verified detection.
- Thresholds (8 failures / 120s, 10 denies / 60s) are lab values.
  Tune them to your environment's baseline before any real use.

## What I would improve next

- Add a second chain (e.g. a web attack) and rules for it, with its
  own synthetic log.
- Tune the frequency/timeframe thresholds from a real baseline
  instead of lab guesses.
- Add a `wazuh-logtest` output file (real, observed) to
  `docs/validation.md` once the manager run is done.
- Test the rules against log format variations (different sshd
  versions, FortiGate firmware).

## Lessons

- A detection is only as good as its validation: a rule that has
  never been fed a matching log line is a guess, not a detection.
- Writing the expected output down first (docs/validation.md) makes
  it obvious when a rule fires for the wrong reason.
- Keeping the synthetic log to one chain, in order, makes it easy
  to tell whether rules fire in sequence or out of order.
