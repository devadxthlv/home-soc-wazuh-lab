# Dependencies

Tools required by the attack-simulation scripts. Install all on the attacker
machine (this Linux Mint host) before running Phase 2.

---

## nmap — Network mapper (`port-scan.sh`)

Used for host discovery, port scanning, and service/version fingerprinting.

```bash
sudo apt update && sudo apt install -y nmap
```

Verify: `nmap --version`

---

## hydra — Network login brute-forcer (`ssh-bruteforce.sh`)

Used for SSH credential brute-force simulation.

```bash
sudo apt update && sudo apt install -y hydra
```

Verify: `hydra -h 2>&1 | head -5`

---

## gobuster — Web directory brute-forcer (`web-path-enum.sh`)

Used for HTTP/HTTPS directory and file enumeration.

```bash
sudo apt update && sudo apt install -y gobuster
```

Verify: `gobuster version`

---

## wordlists — Dirb / Dirbuster word lists (`web-path-enum.sh`)

`web-path-enum.sh` falls back to a built-in minimal list if none of these are
present, but the full lists produce better telemetry coverage.

```bash
sudo apt update && sudo apt install -y wordlists dirb
# Then unpack the rockyou list if needed:
sudo gunzip /usr/share/wordlists/rockyou.txt.gz 2>/dev/null || true
```

Preferred wordlist path used by the script:
- `/usr/share/wordlists/dirb/common.txt`
- `/usr/share/dirb/wordlists/common.txt`
- `/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt`

---

## No extra dependencies — `sudo-enum.sh`

`sudo-enum.sh` uses only built-in Linux utilities (`find`, `id`, `groups`,
`sudo`). No additional packages needed.

---

## Install everything in one shot

```bash
sudo apt update && sudo apt install -y nmap hydra gobuster wordlists dirb
```
