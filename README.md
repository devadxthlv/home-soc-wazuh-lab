# home-soc-wazuh-lab
Building a home SOC using Wazuh 
## Phase 1: Wazuh SIEM Deployment (Complete)

Deployed Wazuh 4.14.6 (manager, indexer, dashboard) natively on Ubuntu Server 26.04 
(ARM64) running in a UTM VM on Apple Silicon.

### Issues encountered & resolved:

**1. Docker deployment incompatible with ARM64**
The official wazuh-docker images are amd64-only. Running them via QEMU emulation 
caused a segfault in wazuh-modulesd. Switched to native package installation instead, 
since Wazuh's manager/indexer packages do support aarch64 directly.

**2. dpkg stuck in half-installed state**
Manually deleting /var/ossec while wazuh-manager was still registered with dpkg broke 
the package's prerm script (it assumed /var/ossec/bin/wazuh-control existed). This 
permanently wedged the package in a "purge desired, half-installed" state that 
`dpkg --purge --force-all` couldn't clear on its own.
Fix: restored a stub wazuh-control script so the maintainer scripts could exit cleanly, 
allowing a proper purge.
Lesson: never manually rm -rf a package's files while it's still registered with dpkg — 
always purge first, or at least stop the service and let dpkg run its own removal scripts.

**3. Dashboard install failing with "No space left on device" despite df showing free space**
Root cause was LVM: the installer's default partitioning left ~half the virtual disk 
unallocated to the root logical volume.
Fix: `sudo lvextend -l +100%FREE /dev/ubuntu-vg/ubuntu-lv` followed by `resize2fs` to 
grow the filesystem online — no reboot needed.
Lesson: check `vgs`/`lvs` right after first boot to confirm the LV actually claims the 
full disk.
<img width="1470" height="956" alt="image" src="https://github.com/user-attachments/assets/148ee1eb-35e6-41e6-8bf6-58854af39f19" />

## Phase 2: Wazuh Agent Deployment (Complete)

Connected a Linux laptop (`archbox`, Arch Linux, x86_64) as a monitored endpoint. The 
manager VM sits on UTM's Shared Network (`192.168.64.5`) and isn't reachable from the 
LAN directly, so the agent talks to the Mac host's Wi-Fi IP (`10.146.132.39`), which 
NATs `1514/1515/55000/443/9200` through to the VM via `pfctl`.

### Issues encountered & resolved:

**1. Agent was already installed but never registered or started**
The laptop already had `wazuh-agent 4.14.6-2` installed via the AUR, with `ossec.conf` 
correctly pre-pointed at `10.146.132.39:1514/tcp`. But `client.keys` was empty and the 
systemd unit was `disabled`/`inactive` — no `ossec.log` even existed yet, confirming the 
service had never actually started.
Fix: registered with `sudo /var/ossec/bin/agent-auth -m 10.146.132.39 -p 1515` (authd had 
open enrollment, no password required), then `systemctl enable --now wazuh-agent`.
Lesson: check for a half-finished install before assuming a fresh one is needed — 
`pacman -Qi wazuh-agent` and an empty `client.keys` told the whole story.

**2. No official Wazuh support for Arch Linux**
Wazuh's docs only cover apt/yum repos (Debian/RHEL); there's no generic tarball install 
for the agent. The AUR `wazuh-agent` package was the practical path.

**3. Proving the NAT chain worked before touching the agent**
`nc -zv 10.146.132.39 1514/1515` succeeding from the laptop wasn't enough proof on its 
own — needed to rule out something on the Mac itself answering instead of the forwarded 
VM.
Fix: confirmed no local Mac listener on those ports (`lsof`), and confirmed the VM side 
with `ss -tlnp` showing `wazuh-remoted` on `1514` and `wazuh-authd` on `1515` bound to 
`0.0.0.0`. Indexer (`9200`) is intentionally bound to `127.0.0.1` on the VM only, so 
verification queries against it have to run from the VM itself, not through the forward.

**4. pam_faillock locked the test account mid brute-force test**
Firing 5 wrong-password SSH attempts at the laptop to generate test alerts also tripped 
`pam_faillock` on the `dev` account, which briefly broke `sudo` on the same box since 
it shares the PAM stack.
Lesson: not a bug — brute-force lockout working as intended — but use a throwaway 
account for detection tests, not the one you're actively SSH'd in as.

**Result:** `agent_control -l` on the manager shows `ID: 001, Name: archbox, IP: any, 
Active`, and the 5 triggered SSH failures came back as correctly decoded, MITRE-tagged 
alerts (rule `5760`, `sshd: authentication failed`, `T1110.001`/`T1021.004`), plus the 
faillock lockout as its own alert (rule `2501`) — confirming the full pipeline from 
laptop through the pf-forwarded Mac IP to the VM's indexer.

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
