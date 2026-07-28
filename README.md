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
