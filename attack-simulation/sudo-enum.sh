#!/usr/bin/env bash
# =============================================================================
# ATT&CK Technique : T1548.003 – Abuse Elevation Control: Sudo and Sudo Caching
#                    T1069      – Permission Groups Discovery
# Description      : Enumerates sudo privileges for the current user and
#                    searches for SUID/SGID binaries. Simulates post-compromise
#                    local privilege-escalation reconnaissance.
# Expected log src : /var/log/auth.log (sudo -l via PAM — see Wazuh rules
#                    100030/100031 in detection-rules/wazuh/local_rules.xml).
#                    SUID/SGID enumeration (`find -perm`) produces NO native
#                    Wazuh or PAM telemetry by default — rules 5402/5403 do
#                    not exist in the real v4.14.6 ruleset. Detecting the
#                    enumeration itself requires auditd command auditing;
#                    see detection-rules/auditd/audit.rules.
# SAFETY           : Runs locally on the endpoint where $1 is the lab IP used
#                    only for labelling purposes. No remote execution. Do NOT
#                    run on systems you do not own.
# =============================================================================

set -euo pipefail

TARGET="${1:-}"

if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <LAB_TARGET_IP>"
  echo "  Example: $0 192.168.56.101"
  echo "  (IP is used for labelling; enumeration runs locally)"
  exit 1
fi

OUTPUT="/tmp/sudo-enum-$(date +%Y%m%d-%H%M%S).txt"

echo "[*] Lab target    : $TARGET"
echo "[*] Technique     : T1548.003 / T1069 – Sudo Enum & Permission Discovery"
echo "[*] Running as    : $(whoami)"
echo "[*] Output file   : $OUTPUT"
echo "" | tee -a "$OUTPUT"

# --- sudo -l ------------------------------------------------------------------
echo "[*] Step 1: Checking sudo privileges (sudo -l)..." | tee -a "$OUTPUT"
echo "=== sudo -l ===" >> "$OUTPUT"
# This invocation is intentionally noisy — it will appear in auth.log
sudo -l 2>&1 | tee -a "$OUTPUT" || echo "[!] sudo -l returned non-zero (may require password)" | tee -a "$OUTPUT"
echo "" | tee -a "$OUTPUT"

# --- SUID binaries ------------------------------------------------------------
echo "[*] Step 2: Searching for SUID binaries..." | tee -a "$OUTPUT"
echo "=== SUID binaries ===" >> "$OUTPUT"
find / -perm -4000 -type f 2>/dev/null | tee -a "$OUTPUT"
echo "" | tee -a "$OUTPUT"

# --- SGID binaries ------------------------------------------------------------
echo "[*] Step 3: Searching for SGID binaries..." | tee -a "$OUTPUT"
echo "=== SGID binaries ===" >> "$OUTPUT"
find / -perm -2000 -type f 2>/dev/null | tee -a "$OUTPUT"
echo "" | tee -a "$OUTPUT"

# --- World-writable directories -----------------------------------------------
echo "[*] Step 4: Searching for world-writable directories..." | tee -a "$OUTPUT"
echo "=== World-writable dirs ===" >> "$OUTPUT"
find / -writable -type d 2>/dev/null | grep -v proc | tee -a "$OUTPUT"
echo "" | tee -a "$OUTPUT"

# --- Groups -------------------------------------------------------------------
echo "[*] Step 5: Listing current user's groups..." | tee -a "$OUTPUT"
echo "=== id / groups ===" >> "$OUTPUT"
id | tee -a "$OUTPUT"
groups | tee -a "$OUTPUT"
echo "" | tee -a "$OUTPUT"

echo "[*] Done. Full output saved to $OUTPUT"
echo "[*] Expected Wazuh alert: sudo command execution (rule 5402/5403)"
