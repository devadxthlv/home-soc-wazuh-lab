# home-soc-wazuh-lab
Building a home SOC using Wazuh — Phase 1: SIEM deployment

## Phase 2: Endpoint agent (Arch Linux laptop)

**Goal:** connect a Linux laptop as a monitored endpoint, reachable only through a NAT chain (laptop → Mac host `pf` port forward → UTM Shared Network VM), and prove alerts flow end-to-end.

### Topology
- Wazuh manager/indexer/dashboard: UTM VM at `192.168.64.5` (Shared Network, not reachable from the LAN directly)
- Mac host: `10.146.132.39` on Wi-Fi, running `pfctl` NAT rules (anchor `wazuh-forward`) redirecting `1514/1515/55000/443/9200` → `192.168.64.5`
- Laptop (`archbox`, Arch Linux, x86_64): `10.146.132.46`, connects out to `10.146.132.39:1514/1515`, never talks to the VM's internal IP directly

### What was already there
The laptop turned out to have `wazuh-agent 4.14.6-2` already installed via AUR, with `ossec.conf` pre-pointed at `10.146.132.39:1514/tcp`. It was never registered (`client.keys` was empty) and the systemd unit was `disabled`/`inactive`. So this wasn't a fresh install — it was finishing a half-done setup, which the logs confirmed (no `ossec.log` existed yet, meaning the service had never actually started).

Note: the official Wazuh docs only cover the apt/yum repos (Debian/RHEL). Arch isn't an official target — the AUR `wazuh-agent` package is the practical path there, since there's no generic tarball install for the agent.

### Connectivity check before touching the agent
Ran `nc -zv 10.146.132.39 1514` and `:1515` from the laptop — both succeeded. Cross-checked that this wasn't a false positive (e.g. something on the Mac itself answering instead of the forwarded VM) by confirming `lsof` showed no local Mac listener on those ports, and `ss -tlnp` on the VM showed `wazuh-remoted` on `1514` and `wazuh-authd` on `1515` bound to `0.0.0.0`. So the full NAT chain (laptop → pf → VM) was proven against the real service, not assumed from a green `nc` result.

Indexer (`9200`) on the VM is bound to `127.0.0.1` only — by design, not a forwarding gap. Verification queries against it have to run from the VM itself.

### Registration
`authd` on the manager had `use_password: no` (open enrollment, no `authd.pass` file), so registration was a single step from the laptop:
```
sudo /var/ossec/bin/agent-auth -m 10.146.132.39 -p 1515
```
Came back with `Valid key received`, agent name auto-derived as `archbox`.

### Starting the service
`systemctl enable --now wazuh-agent` triggered an active-response reload (visible as a few seconds of flapping child processes in `systemctl status`) before settling. `ossec.log` confirmed the real result:
```
wazuh-agentd: INFO: Connected to the server ([10.146.132.39]:1514/tcp).
```
`agent_control -l` on the manager confirmed: `ID: 001, Name: archbox, IP: any, Active`.

### Test alerts — and an unplanned side effect
Fired 5 deliberately wrong-password SSH attempts at the laptop from the Mac. Two things worth noting:

1. A `sudo` check run against the laptop *during* the brute-force test intermittently failed with "no password was provided" — turned out to be `pam_faillock` temporarily locking the `dev` account after the consecutive failures (it logged `Consecutive login failures for user dev account temporarily locked`), which briefly affected `sudo` auth too since it's the same PAM stack. Not a bug in the setup — a real side effect of testing brute-force detection against an account that also does interactive work, and worth remembering for future test runs (use a throwaway account instead of the one you SSH in as).
2. The alerts confirmed the pipeline is decoding and enriching correctly, not just relaying raw log lines — the 5 `Failed password` lines came back as rule `5760` (`sshd: authentication failed`, MITRE `T1110.001` / `T1021.004`, level 5) with `agent.name: archbox` and `data.srcip: 10.146.132.39` populated, plus the faillock lockout landed as its own alert (rule `2501`).

Sample alert (from `https://192.168.64.5:9200/wazuh-alerts-*/_search` on the manager):
```json
{
  "agent": { "id": "001", "name": "archbox", "ip": "10.146.132.46" },
  "rule": {
    "id": "5760",
    "level": 5,
    "description": "sshd: authentication failed.",
    "groups": ["syslog", "sshd", "authentication_failed"],
    "mitre": { "id": ["T1110.001", "T1021.004"], "tactic": ["Credential Access", "Lateral Movement"] }
  },
  "data": { "srcip": "10.146.132.39", "dstuser": "dev", "srcport": "49711" },
  "full_log": "Aug 02 03:56:24 archbox sshd-session[3973]: Failed password for dev from 10.146.132.39 port 49711 ssh2"
}
```

### Outcome
End-to-end verified: laptop → pf-forwarded Mac IP → VM manager → indexer, with correctly decoded, MITRE-tagged alerts. The only real "bug" was state, not config — an agent that had been installed and pointed at the right address but never registered or started. Everything else (the NAT chain, `authd`, the decoder pipeline) worked on the first real attempt once that was fixed.
