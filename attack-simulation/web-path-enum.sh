#!/usr/bin/env bash
# =============================================================================
# ATT&CK Technique : T1595.003 – Active Scanning: Wordlist Scanning
# Description      : Runs Gobuster directory brute-force against a web server
#                    on the lab target to enumerate hidden paths and files.
# Expected log src : Web server access log (e.g. /var/log/apache2/access.log
#                    or /var/log/nginx/access.log) → Wazuh web-attack rules
#                    (31100–31199)
# SAFETY           : Only targets the lab IP passed in as $1 on port 80/443.
#                    No hardcoded host. Do NOT run against systems you do not own.
# =============================================================================

set -euo pipefail

TARGET="$1"

if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <TARGET_IP>"
  echo "  Example: $0 192.168.56.101"
  exit 1
fi

# Use a small built-in wordlist if the common ones aren't present
WORDLIST=""
for candidate in \
  /usr/share/wordlists/dirb/common.txt \
  /usr/share/dirb/wordlists/common.txt \
  /usr/share/wordlists/dirbuster/directory-list-2.3-small.txt; do
  if [[ -f "$candidate" ]]; then
    WORDLIST="$candidate"
    break
  fi
done

# Fallback: generate a tiny inline wordlist
if [[ -z "$WORDLIST" ]]; then
  WORDLIST=$(mktemp)
  cat > "$WORDLIST" <<EOF
admin
login
dashboard
api
config
backup
uploads
static
images
js
css
robots.txt
.htaccess
wp-admin
phpmyadmin
EOF
  echo "[!] No system wordlist found — using built-in fallback ($WORDLIST)"
fi

OUTPUT="/tmp/web-enum-$(date +%Y%m%d-%H%M%S).txt"
BASE_URL="http://$TARGET"

echo "[*] Target        : $BASE_URL"
echo "[*] Technique     : T1595.003 – Wordlist Scanning"
echo "[*] Tool          : gobuster"
echo "[*] Wordlist      : $WORDLIST"
echo "[*] Output file   : $OUTPUT"
echo ""

# --- HTTP scan ----------------------------------------------------------------
echo "[*] Step 1: HTTP directory enumeration (port 80)..."
gobuster dir \
  -u "$BASE_URL" \
  -w "$WORDLIST" \
  -t 20 \
  -o "$OUTPUT" \
  -x php,html,txt,bak \
  --no-error \
  -v

# --- HTTPS scan (best-effort) -------------------------------------------------
echo ""
echo "[*] Step 2: HTTPS directory enumeration (port 443, ignoring TLS errors)..."
gobuster dir \
  -u "https://$TARGET" \
  -w "$WORDLIST" \
  -t 20 \
  -k \
  -o "${OUTPUT%.txt}-https.txt" \
  -x php,html,txt,bak \
  --no-error \
  -v || echo "[!] HTTPS scan failed or no HTTPS service — skipping."

echo ""
echo "[*] Done. HTTP results saved to $OUTPUT"
echo "[*] Expected Wazuh alert: web enumeration / 40x burst (rules 31100–31199)"
