# detection-rules

Detection library for the four adversary-emulation scripts in
[`attack-simulation/`](../attack-simulation). Each script maps to a custom
Wazuh rule (extending the stock ruleset where one already exists) and an
equivalent standalone Sigma rule.

**Status: Wazuh side is syntax-authored and validated offline only.** The
Wazuh manager in this lab is currently down, so no rule in
`wazuh/local_rules.xml` has fired against real telemetry or been evaluated
by a live manager - it's been checked for XML well-formedness only.
`sigma/*.yml` is likewise validated for YAML syntax and required Sigma
fields, not runtime-tested.

Where a host-level **sensor** (auditd, and later Suricata) has been added to
close a documented gap, that sensor layer itself IS validated locally with
real evidence - see "Sensor-validated, Wazuh alert pending Phase 2" below.
The distinction matters: a sensor correctly capturing an event is not the
same as a Wazuh alert firing, and this README says exactly which is true
for each row.

Wazuh rule IDs referenced throughout (5xxx, 31xxx, 40xxx) were pulled
directly from the official ruleset at the exact deployed manager version,
[`wazuh/wazuh@v4.14.6`](https://github.com/wazuh/wazuh/tree/v4.14.6/ruleset/rules)
(matching the version recorded in the top-level repo README) - not guessed
from memory or from a community mirror, which turned out to number some of
these rules differently.

## Coverage map

| Attack Script | ATT&CK ID | Wazuh Rule ID | Sigma File | Log Source |
|---|---|---|---|---|
| `ssh-bruteforce.sh` | T1110.001 | `100010`, `100011`, `100012` (extend base `5710`, `5760`, `5503`) | [`sigma/ssh_bruteforce.yml`](sigma/ssh_bruteforce.yml) | `/var/log/auth.log` - sshd + PAM |
| `port-scan.sh` | T1046 | `100020` (extends base `5706`) | [`sigma/nmap_service_scan.yml`](sigma/nmap_service_scan.yml) | `/var/log/auth.log` - sshd banner-grab side effect only |
| `sudo-enum.sh` | T1548.003 / T1069 | `100030`, `100031` (extend base `5501`) + `100050`-`100052` (extend base `80700`, auditd) | [`sigma/sudo_enum.yml`](sigma/sudo_enum.yml) | `/var/log/auth.log` (PAM sudo session) + `/var/log/audit/audit.log` (auditd, Steps 1-3) |
| `web-path-enum.sh` | T1595.003 | `100040` (extends base `31101`) | [`sigma/web_path_enum.yml`](sigma/web_path_enum.yml) | web server access log (apache2/nginx) |

Full rule bodies, base-SID comments, and per-rule reasoning live in
[`wazuh/local_rules.xml`](wazuh/local_rules.xml).

## Why "extend" instead of new rules from scratch

Three of the four behaviors are already partially covered by Wazuh's stock
ruleset:

- **SSH brute force** - `5710`→`5712` (invalid user) and `5760`→`5763`
  (failed password) already escalate to a level-10 alert at 8 events/120s.
- **sudo** - `5501` already logs every PAM session open, sudo included.
- **web enumeration** - `31101`→`31151` already escalates 400-error bursts
  to a level-10 alert at 14 events/90s.

Rewriting matches for those same log lines from scratch would just create
noisy duplicate alerts. Instead, `100010`-`100040` build on top of the base
SIDs via `if_matched_sid` with **tighter frequency/timeframe windows tuned
to each tool's actual concurrency** (Hydra `-t 4`, Gobuster `-t 20`), which
fire faster and with higher confidence than the generic stock thresholds,
and carry more precise MITRE sub-technique tags than the stock rules do.
`nmap` is the exception - see below.

## Sensor-validated, Wazuh alert pending Phase 2

This was a "Known detection gap" as of the Day 3 writeup. The sensor side
is now built and validated locally with real evidence; what's still missing
is the Wazuh manager (offline) to actually turn the sensor's output into an
alert. **Do not read this as "detected" — read it as "the sensor correctly
captures the activity; the Wazuh side is authored but has never fired."**

- **SUID/SGID enumeration (`sudo-enum.sh`, Steps 1-3: `sudo -l`, `find
  -perm -4000`, `find -perm -2000`) - covered via auditd.**
  `detection-rules/auditd/audit.rules` watches `execve()` of `/usr/bin/sudo`
  and `/usr/bin/find` directly (independent of PAM), plus reads of
  `/etc/shadow`/`/etc/sudoers`. This was **locally validated**: the rules
  were loaded with `auditctl -R`, `sudo-enum.sh` was run for real against
  localhost, and `ausearch` confirmed both the exact `sudo -l` invocation
  and the `find / -perm -4000 -type f` invocation were captured with full
  argv, tagged with their respective keys. See the validation transcript in
  the commit for this change.
  `detection-rules/wazuh/local_rules.xml` rules `100050`-`100052` are
  authored to match these events via Wazuh's stock `audit.key` field (from
  its built-in auditd decoder) but **cannot fire yet** - the manager is
  offline, and even once it's up, the agent's `ossec.conf` needs a
  `<localfile>` block forwarding `/var/log/audit/audit.log` in `audit`
  format (see the comment block above rules `100050`-`100052`). Still true
  regardless: **we detect the enumeration COMMAND (the `find`/`sudo`
  invocation itself), not the filesystem reads `find` performs while
  walking the tree** - auditing every `stat()`/`openat()` `find` makes
  would be enormous noise for no extra signal.

## Known detection gaps (not faked)

A few things these scripts do are genuinely **not** covered here, on
purpose, rather than papered over with a rule that wouldn't actually fire
on this lab's real telemetry:

- **Full TCP port sweep (`port-scan.sh`, Phase 1 ping sweep + Phase 2 `-p-`
  scan).** The only nmap-related rule here (`100020`) catches the slice of
  the scan that happens to probe port 22 (via sshd's "Did not receive
  identification string" log line, base rule `5706`). The rest of a SYN
  scan against 65,535 ports leaves no comparable application-log artifact
  on a bare Linux host. Wazuh does ship a dedicated network-scan rule
  (`40601`), but it's keyed on `if_matched_group connection_attempt`, which
  in the stock ruleset is only emitted by network-perimeter firewall/IDS
  device decoders (Cisco PIX/ASA, NetScreen, SonicWall, etc.) - not by
  plain host syslog. This lab has no such device in the log pipeline, so
  `40601` would never fire here even though it exists. Closing this gap
  for real would mean enabling `iptables`/`ufw` connection logging on the
  target (which *does* feed the stock `firewall_rules.xml`) or adding a
  network IDS (Suricata/Zeek) alongside Wazuh.

## Layout

```
detection-rules/
├── README.md               this file
├── wazuh/
│   └── local_rules.xml      custom rules, one <group> per attack script
├── sigma/
│   ├── ssh_bruteforce.yml
│   ├── nmap_service_scan.yml
│   ├── sudo_enum.yml
│   └── web_path_enum.yml
└── auditd/
    └── audit.rules          command-execution sensor closing the sudo/SUID gap
```
