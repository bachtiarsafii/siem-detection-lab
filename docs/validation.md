# Validation — siem-detection-lab

> **SYNTHETIC worked example.** The log in `logs/synthetic-attack.log`
> is SYNTHETIC lab data (RFC 5737 documentation IPs, attacker
> 203.0.113.50, host lab-web, 14 Sep 2026). Everything below records
> output that was **actually observed** by running real Wazuh
> (`wazuh-logtest`) — nothing here is simulated.
> The full verbatim output is in `docs/wazuh-logtest-real-output.txt`.

## Environment

- Wazuh version: **4.14.11** (wazuh-manager 4.14.11-1, manager only;
  no indexer/dashboard), installed from the official Wazuh apt repo
- Wazuh manager: this VM (Ubuntu 24.04), service stopped/disabled
  after each run; rule file restored to stock afterwards
- Rule file location on manager: `/var/ossec/etc/rules/local_rules.xml`
  (copy of `rules/wazuh-rules.xml` from this repo)
- Date of latest run: **2026-12-01 ~18:47 UTC** (earlier run 2026-12-01
  ~18:36 UTC, before the 100101/100103 fixes below)
- Structural check date: 2026-12-01

## Steps (how to reproduce)

1. Install wazuh-manager 4.14.11 and copy `rules/wazuh-rules.xml`
   to `/var/ossec/etc/rules/local_rules.xml`.
2. Verify the rules load: `/var/ossec/bin/wazuh-analysisd -t`
   (must exit 0 with no ERROR/CRITICAL).
3. Start analysisd (`/var/ossec/bin/wazuh-analysisd`) and feed the
   log lines to `wazuh-logtest` in one session, in order:

```bash
grep -v '^#' logs/synthetic-attack.log | /var/ossec/bin/wazuh-logtest
```

Feed only the 21 log lines (skip the 12 `#` comment header lines
in the file — they are documentation, not log events).
The log is SYNTHETIC — RFC 5737 documentation IPs only.

## Fixes applied to the rules file before these runs

The repo's rules file originally failed to load
(`wazuh-analysisd -t`: `ERROR (1226) ... Bad attribute closing
for 'encoding'='UTF-8'` + `CRITICAL (1220)`). These fixes were
applied to `rules/wazuh-rules.xml` (and the validator re-run:
**35/35**):

1. Deleted the `<?xml ... encoding="UTF-8"?>` prolog (stock Wazuh
   rule files have none).
2. Rule 100103 regex rewritten without parentheses groups
   (Wazuh OS_Regex does not support them).
3. Rule 100100: `<if_matched_sid>5710</if_matched_sid>` →
   `<if_matched_sid>5716</if_matched_sid>` (5710 is the
   non-existent-user rule; 5716 is the Failed-password rule).
4. Rule 100101: `<if_sid>5716</if_sid>` → `<if_sid>5715</if_sid>`
   (5715 is the authentication-success rule).
5. Rules 100102/100103: deleted `<if_sid>5900</if_sid>`
   (rule 5900 does not exist).
6. Rule 100104: the prescribed deletion of `<if_sid>4000</if_sid>`
   (rule 4000 does not exist) left the rule un-loadable, because a
   frequency rule **requires** an `if_matched_sid`. It was
   replaced with the real FortiGate grouping parent
   `<if_matched_sid>81618</if_matched_sid>` (81618 is the level-1
   FortiGate traffic rule; the level-0 grouping rule 81603 does
   not count for frequency purposes — verified empirically).
7. The FortiGate deny lines in `logs/synthetic-attack.log` were
   rewritten to realistic FortiOS 6 format (`logid=... type=traffic
   subtype=forward level=notice vd=root` added) and the `fortigate:`
   program prefix was removed — the stock FortiGate decoders
   declare no `<program_name>`, so a line with program `fortigate`
   matched no decoder ("No decoder matched"); without the prefix
   the lines decode as `fortigate-firewall-v6` with srcip extracted.

## Fixes applied in the second round (2026-12-01 ~18:47 UTC)

After the first real run, 100101 and 100103 still did not fire.
Both were fixed empirically (each variant tested with a real
`wazuh-logtest` run; only variants that observably fired were kept):

8. Rule 100101 restructured. The `if_matched_sid`-based forms do
   not work in this chain, verified by testing:
   - Adding `frequency="1"` is **invalid** — Wazuh rejects it
     (`ERROR: Invalid frequency: 1. Must be higher than 1 and
     lower than 10000`), so the rules file does not load at all.
   - With `frequency="2"` (the minimum valid value) it still
     does not fire: frequency counts how many times the parent
     rule fired, and rule 100100 fires only once per chain.
   - Dropping `if_matched_sid` and using `<if_sid>5715</if_sid>`
     with `frequency="2"` also does not fire: the chain has only
     one Accepted line, so 5715 matches once.
   - The working form copies the stock rule 40112 idiom (40112
     itself fires on this exact Accepted line): `<if_group>
     authentication_success</if_group>` + `<if_matched_group>
     authentication_failures</if_matched_group>` + `<same_source_ip
     />` + `timeframe="300"` + `<match>Accepted password</match>`,
     with **no frequency** attribute. Level raised 12 → **13**
     so it displays over stock 40112 (level 12), which otherwise
     shadows it at the same level. The description was updated to
     match what the rule now does (group correlation on prior
     authentication failures, not chaining on rule 100100).
9. Rule 100103 regex rewritten again. The prescribed `add .* to
   group 'sudo'` does **not** match — proven by a diagnostic run:
   a temporary rule with the plain regex `sudo` displayed on the
   usermod line while 100103 with `add .* ...` at a higher level
   did not. OS_Regex `.*` does not backtrack, so `.*` followed by
   more literal text fails to match. The working regex is the
   plain substring `to group 'sudo'|to group 'wheel'` (level 9
   unchanged).
10. During diagnostics it was also confirmed that rule levels must
    be 0–16 (`ERROR: Invalid level: 17`) — a temporary diagnostic
    rule at level 17 broke the whole file load and was removed.

## Actual output — `wazuh-logtest`, actually run (2026-12-01 ~18:47 UTC)

Full verbatim output (682 lines): `docs/wazuh-logtest-real-output.txt`.

One rule displayed per event (logtest reports a single rule per
event). 21 events, 12 alerts generated.

| # | Event | Rule displayed (level) | Alert? |
|---|-------|------------------------|--------|
| 1–7 | Failed password ×7 | 5760 (5) stock "sshd: authentication failed" | yes ×7 |
| 8 | Failed password (8th) | **5763 (10)** stock "sshd: brute force trying to get access to the system" | yes |
| 9 | Accepted password | **100101 (13)** custom "Successful SSH login after multiple failed logins from the same source (brute-force correlation)" | yes |
| 10 | new user backupsvc | **5902 (8)** stock "New user added to the system" | yes |
| 11 | usermod to sudo | **100103 (9)** custom "User added to sudo/wheel group (privilege escalation path)" | yes |
| 12–20 | FortiGate deny ×9 | 81618 (1) stock "Fortigate: Traffic to be aware of" | no |
| 21 | FortiGate deny (10th) | **100104 (10)** custom "FortiGate deny burst" | yes |

Note: logtest also prints `WARNING: Mitre Technique ID 'T1110.001'
not found in database` (and T1021.004) — those warnings are about
the *stock* rules' MITRE IDs; this manager install has no MITRE
database populated. They do not affect the custom rules.

## Result — per rule, exactly as observed

| Rule | MITRE ATT&CK | Verdict |
|------|--------------|---------|
| 100100 SSH brute force | T1110.001 | **NOT DISPLAYED in the chain** — stock 5763 (level 10, same frequency 8 / timeframe 120s, same parent chain) is what logtest reports on the 8th Failed line. The custom rule's *logic* was verified separately: with the rules temporarily raised to level 16 it fired and displayed on 8× `Failed publickey` lines (where stock 5760 does not compete), so the frequency counting on 5716 works — but in the real `Failed password` chain it is shadowed by the stock rule. |
| 100101 Successful login after brute force | T1078 | **PASS — fires and displays** on the Accepted line (level 13, group-based correlation; see fix 8 above). |
| 100102 New local user created | T1136.001 | **Logic works, NOT DISPLAYED in the chain** — stock 5902 (level 8, same level) is displayed on the useradd line. In the level-16 diagnostic run, 100102 fired and displayed, so its regex (`new user\|useradd`) matches the log line; it loses the display to the stock rule at the same level. (In the earlier 18:36 run the shadowing rule was 40501 at level 15; 40501 no longer fires in this chain because its "attacks"-group correlation depends on stock 40112 displaying on the Accepted line, and 100101 now displays instead.) |
| 100103 Sudo/wheel group change | T1098 | **PASS — fires and displays** on the usermod line (level 9, regex `to group 'sudo'\|to group 'wheel'`; see fix 9 above). |
| 100104 FortiGate deny burst | T1071.001 | **PASS — fires and displays** on the 10th deny line (level 10). |

## Summary

- Structural validation: **PASS (35/35)** — actually run
  (`python3 scripts/validate_rules.py`, 2026-12-01).
- Rules file loads clean: **PASS** — `wazuh-analysisd -t` exit 0.
- `wazuh-logtest` (real run, 2026-12-01 ~18:47 UTC, Wazuh 4.14.11):
  **3 of 5 custom rules display as expected (100101, 100103,
  100104)**; 100100 and 100102 have working logic but are shadowed
  by same-level stock rules in this chain (5763 and 5902).
  Do not present this lab as "all 5 rules firing" — the table
  above is the honest record.

## Notes

- The structural check `python3 scripts/validate_rules.py` validates
  the XML and the synthetic log only. It is not a substitute for
  `wazuh-logtest` on a real manager.
- The FortiGate deny-burst MITRE mapping (T1071.001) is a lab
  mapping, not a vendor-verified detection.
- The portfolio's SIEM snippet still shows rule 100100 with
  `<if_matched_sid>5710</if_matched_sid>`; the repo rule now chains
  on 5716 because 5710 is the non-existent-user rule and can never
  count Failed-password lines. That discrepancy is a decision for
  the portfolio, not this repo.
- Rule 100101's level in this repo is now 13 (raised from 12 so it
  displays over stock 40112), and its structure is group-based
  rather than chained on rule 100100. If the portfolio ever shows
  rule 100101, use the group-based form at level 13.
