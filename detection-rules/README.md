# detection-rules

Detection library for the four adversary-emulation scripts in
[`attack-simulation/`](../attack-simulation). Each script maps to a custom
Wazuh rule (extending the stock ruleset where one already exists) and an
equivalent standalone Sigma rule.

**Status: syntax-authored and validated offline only.** The Wazuh server in
this lab is currently down, so nothing here has been deployed against a live
manager or fired against real telemetry. `wazuh/local_rules.xml` has been
checked for XML well-formedness and `sigma/*.yml` for valid YAML + required
Sigma fields, but none of it has been runtime-tested end to end yet.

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
| `sudo-enum.sh` | T1548.003 / T1069 | `100030`, `100031` (extend base `5501`) | [`sigma/sudo_enum.yml`](sigma/sudo_enum.yml) | `/var/log/auth.log` - PAM sudo session, Step 1 only |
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

- **SUID/SGID/world-writable enumeration and `id`/`groups` (`sudo-enum.sh`,
  Steps 2-5).** These run as the unprivileged invoking user and never touch
  PAM or sudo - there is no auth.log line to detect at all. The script's
  own header comment claims "Wazuh FIM alerts... rules 5402/5403" would
  catch this; verified against the official v4.14.6 ruleset, **those rule
  IDs don't exist**, and even a correctly-configured FIM/syscheck rule
  would only fire on a file being added or modified inside a monitored
  path, not on a passive read during enumeration - so that expectation
  wouldn't have worked anyway. Real coverage would need Linux auditd
  execve auditing (watching `execve` of `find`) or an EDR agent with
  process-monitoring, neither of which is configured in this lab.

## Layout

```
detection-rules/
├── README.md               this file
├── wazuh/
│   └── local_rules.xml      custom rules, one <group> per attack script
└── sigma/
    ├── ssh_bruteforce.yml
    ├── nmap_service_scan.yml
    ├── sudo_enum.yml
    └── web_path_enum.yml
```
