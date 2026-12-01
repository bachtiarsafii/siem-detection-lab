# Validation — siem-detection-lab

> **SYNTHETIC worked example.** This file records the structural
> validation that was actually run, and shows the expected
> `wazuh-logtest` output *format* as a synthetic example.
> `wazuh-logtest` itself has **not** been run yet — there is no
> Wazuh manager in this environment. Do not present the example
> block below as observed output. Run the steps on your own
> manager, then replace the "Actual output" section with what you
> actually observed.

## Environment

- Wazuh version: 4.10.x (example — use your manager's version)
- Wazuh manager: lab-wazuh-01 (example lab hostname — use yours)
- Rule file location on manager: `/var/ossec/etc/rules/local_rules.xml`
- Date of structural check: 2026-12-01

## Steps

1. Copy `rules/wazuh-rules.xml` into the manager's local rules file
   and restart the Wazuh manager (or reload rules).
2. For each rule below, feed the matching log line(s) to `wazuh-logtest`:

```bash
/var/ossec/bin/wazuh-logtest
```

Paste one log line at a time from `logs/synthetic-attack.log`
(the file is SYNTHETIC — RFC 5737 documentation IPs only).

## Expected output (per rule)

| Rule | MITRE ATT&CK | Expected `wazuh-logtest` result |
|------|--------------|----------------------------------|
| 100100 SSH brute force | T1110.001 | Fires after the 8th `Failed password` line from one source within 120s; level 10 |
| 100101 Successful login after brute force | T1078 | Fires on the `Accepted password` line from a source that triggered 100100; level 12 |
| 100102 New local user created | T1136.001 | Fires on the `new user` / `useradd` line; level 8 |
| 100103 Sudo/wheel group change | T1098 | Fires on the `usermod ... to group 'sudo'` line; level 9 |
| 100104 FortiGate deny burst | T1071.001 | Fires after the 10th `action=deny` line from one source within 60s; level 10 (lab mapping) |

## Actual output

### Structural check — actually run (2026-12-01)

```bash
python3 scripts/validate_rules.py
# Result: 35/35 checks passed, exit code 0.
# Verified: the XML is well-formed, the 5 rule IDs are unique and
# in range 100100-100199, each rule has a level, description,
# MITRE id and match condition, and the synthetic log contains
# each rule's pattern in chain order (8x Failed password, then
# Accepted password, new user, sudo group change, 10x deny).
```

### `wazuh-logtest` — not yet run (PENDING)

Example of the expected output **format** (SYNTHETIC — this block
shows what the output looks like, not output that was observed):

```
**Phase 1: Completed pre-decoding.
    full event: 'Sep 14 02:12:38 lab-web sshd[2105]: Failed password for root from 203.0.113.50 port 51148 ssh2'
    ...
**Rule 100100 (level 10) -> 'SSH brute force: 8+ failed logins from 203.0.113.50 in 2 minutes'
    ...
```

Run it yourself per the steps above and paste the real output
here, replacing this example block.

## Result

- Structural validation: **PASS (35/35)** — actually run, see above.
- `wazuh-logtest`: **PENDING** — no Wazuh manager in this
  environment. Per rule: not yet verified against a real manager.

## Notes

- The structural check `python3 scripts/validate_rules.py` validates
  the XML and the synthetic log only. It is not a substitute for
  `wazuh-logtest` on a real manager.
- The FortiGate deny-burst MITRE mapping (T1071.001) is a lab
  mapping, not a vendor-verified detection.
