# attack-simulation/

A library of adversary-emulation scripts built to generate telemetry that
Wazuh detection rules will catch in Phase 2 of the home SOC lab.

Each script is mapped to one or more [MITRE ATT&CK](https://attack.mitre.org/)
techniques and targets only the lab IP passed in as `$1`. Nothing here is
designed to be run against systems you do not own.

---

## Scripts

| File | ATT&CK Technique | Description |
|---|---|---|
| `ssh-bruteforce.sh` | T1110.001 – Brute Force: Password Guessing | Hydra SSH brute force against the lab target |
| `port-scan.sh` | T1046 – Network Service Discovery | Nmap service/version scan of the lab target |
| `sudo-enum.sh` | T1548.003 / T1069 – Abuse Elevation Control / Permission Groups Discovery | Enumerate sudo rights and SUID binaries on the local machine |
| `web-path-enum.sh` | T1595.003 – Active Scanning: Wordlist Scanning | Directory brute-force against a lab web host |

---

## Usage

Each script takes the lab target IP as its first argument:

```bash
bash ssh-bruteforce.sh <TARGET_IP>
bash port-scan.sh <TARGET_IP>
bash sudo-enum.sh <TARGET_IP>
bash web-path-enum.sh <TARGET_IP>
```

> **Phase 2 note:** Run these only when the Wazuh server and target VM are
> online. Watch Wazuh's Security Events dashboard for triggered alerts as
> each script runs.

---

## Dependencies

See [`dependencies.md`](./dependencies.md) for required tools and install commands.
