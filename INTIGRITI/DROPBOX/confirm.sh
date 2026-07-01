#!/bin/bash
# ============================================================
#  Dropbox Intigriti — Finding Confirmation Script
#  Usage: ./confirm.sh <investigate_dir> [finding_type]
#
#  Helps validate high-signal findings before submitting to Intigriti.
# ============================================================

INVESTIGATE_DIR="${1:-.}"
TYPE="${2:-all}"   # all | takeover | token | api | cors

R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'; NC='\033[0m'

FINDINGS="$INVESTIGATE_DIR/findings.txt"
ALERTS="$INVESTIGATE_DIR/alerts.txt"

banner() {
    echo -e "${B}
╔══════════════════════════════════════════════════════════╗
║  Dropbox Confirmation Helper — Intigriti                 ║
║  Directory : $INVESTIGATE_DIR
╚══════════════════════════════════════════════════════════╝${NC}"
}

confirm_takeover() {
    echo -e "\n${Y}=== Subdomain Takeover Validation ===${NC}"
    local candidates="$INVESTIGATE_DIR/critical/takeovers.txt"
    [[ ! -f "$candidates" ]] && { echo "No takeover file"; return; }

    while IFS= read -r host; do
        host=$(echo "$host" | awk '{print $1}')
        [[ -z "$host" ]] && continue
        echo -e "\nTesting: $host"
        code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 8 "https://$host")
        body=$(curl -sk --max-time 8 "https://$host" | head -c 500)
        echo "HTTP: $code"
        if echo "$body" | grep -qiE "NoSuchDistribution|github pages|not found|no site|Fastly error"; then
            echo -e "${G}[+] Likely takeover confirmed!${NC}"
        else
            echo -e "${Y}[-] Needs manual review${NC}"
        fi
    done < <(grep -o 'https\?://[^ ]\+' "$candidates" 2>/dev/null || cat "$candidates")
}

confirm_token() {
    echo -e "\n${Y}=== Token / Secret Validation ===${NC}"
    local jsfile="$INVESTIGATE_DIR/js/findings.json"
    if [[ -f "$jsfile" ]]; then
        echo "Critical/High JS findings:"
        jq -r '.[] | select(.severity == "CRITICAL" or .severity == "HIGH") | "\(.desc): \(.value)"' "$jsfile" 2>/dev/null || echo "No high findings"
    else
        echo "No JS findings.json"
    fi
    echo -e "${Y}→ Do NOT test real tokens without permission!${NC}"
}

confirm_api() {
    echo -e "\n${Y}=== API Endpoint Validation ===${NC}"
    local apifile="$INVESTIGATE_DIR/api/api_deep.txt"
    if [[ -f "$apifile" ]]; then
        cat "$apifile"
    else
        echo "No API report found"
    fi
}

confirm_cors() {
    echo -e "\n${Y}=== CORS Validation ===${NC}"
    local corsfile="$INVESTIGATE_DIR/medium/cors.txt"
    [[ -f "$corsfile" ]] && cat "$corsfile" || echo "No CORS issues logged"
}

main() {
    banner

    case "$TYPE" in
        all)
            confirm_takeover
            confirm_token
            confirm_api
            confirm_cors
            ;;
        takeover) confirm_takeover ;;
        token)    confirm_token ;;
        api)      confirm_api ;;
        cors)     confirm_cors ;;
        *) echo "Unknown type. Use: all | takeover | token | api | cors" ;;
    esac

    echo -e "\n${G}Confirmation complete.${NC}"
    echo "Remember:"
    echo "• Only test what you own"
    echo "• Document clear impact for Intigriti"
    echo "• Attach PoCs/screenshots"
}

main
