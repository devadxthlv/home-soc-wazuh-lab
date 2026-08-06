#!/usr/bin/env bash
# =============================================================================
# ATT&CK Technique : T1046 – Network Service Discovery
# Description      : Runs an Nmap service and version scan against the lab
#                    target to enumerate open ports and running services.
# Expected log src : /var/log/syslog or IDS/network tap → Wazuh decoder
#                    'nmap' or custom network rule
# SAFETY           : Only targets the lab IP passed in as $1. No hardcoded
#                    host. Do NOT run against systems you do not own.
# =============================================================================

set -euo pipefail

TARGET="$1"

if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <TARGET_IP>"
  echo "  Example: $0 192.168.56.101"
  exit 1
fi

OUTPUT_DIR="/tmp/nmap-scan-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUTPUT_DIR"

echo "[*] Target        : $TARGET"
echo "[*] Technique     : T1046 – Network Service Discovery"
echo "[*] Tool          : nmap"
echo "[*] Output dir    : $OUTPUT_DIR"
echo ""

# Phase 1 — fast ping/host discovery
echo "[*] Phase 1: Host discovery..."
nmap -sn "$TARGET" -oN "$OUTPUT_DIR/host-discovery.txt"

# Phase 2 — TCP SYN scan + service/version detection on common ports
echo ""
echo "[*] Phase 2: Service/version scan (top 1000 ports)..."
nmap \
  -sS \
  -sV \
  -O \
  --version-intensity 5 \
  -T4 \
  -p- \
  --open \
  -oA "$OUTPUT_DIR/service-scan" \
  "$TARGET"

# Phase 3 — default NSE scripts against discovered open ports
echo ""
echo "[*] Phase 3: Default NSE script scan..."
nmap \
  -sC \
  -sV \
  -T4 \
  --open \
  -oA "$OUTPUT_DIR/script-scan" \
  "$TARGET"

echo ""
echo "[*] Done. Results saved to $OUTPUT_DIR/"
echo "[*] Expected Wazuh alert: network anomaly / port-scan detection rule"
