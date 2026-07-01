#!/bin/bash
# ============================================================
#  Dropbox Intigriti Bug Bounty — Findings Investigation
#  Usage: ./investigate_dropbox.sh [recon_dir] [phase]
#
#  Phases: all | takeovers | js | api | cors | sign | dash | nuclei | report
# ============================================================

RECON_DIR="${1:-.}"
PHASE_FILTER="${2:-all}"
STAMP=$(date +%Y%m%d_%H%M%S)
OUT="investigate_dropbox_${STAMP}"

R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'
B='\033[0;34m'; C='\033[0;36m'; M='\033[0;35m'; NC='\033[0m'; BOLD='\033[1m'

LIVE_HOSTS="${RECON_DIR}/http/live_urls.txt"
RESOLVED="${RECON_DIR}/dns/resolved.txt"
TAKEOVERS="${RECON_DIR}/dns/takeover_candidates.txt"
JS_FINDINGS="${RECON_DIR}/js/findings.json"

banner() {
    echo -e "${C}
╔══════════════════════════════════════════════════════════╗
║   Dropbox · Intigriti · Findings Investigation          ║
║   Recon   : ${RECON_DIR}
║   Output  : ${OUT}
║   Program : app.intigriti.com/programs/dropbox          ║
╚══════════════════════════════════════════════════════════╝${NC}"
}

info()    { echo -e "${Y}    [*] $1${NC}"; }
ok()      { echo -e "${G}    [+] $1${NC}"; }
note()    { echo -e "${M}    [~] $1${NC}"; }
alert()   { echo -e "${R}  [!] $1${NC}"; echo "[$(date -u +%T)] $1" >> "${OUT}/alerts.txt"; }
phase()   { echo -e "\n${B}${BOLD}[◆] $1${NC}\n"; }
finding() {
    echo -e "${R}${BOLD}  ████ FINDING: $1${NC}"
    echo "[FINDING][$(date -u +%T)] $1" >> "${OUT}/findings.txt"
}

count() { wc -l < "$1" 2>/dev/null || echo 0; }
http_code() { curl -sk --max-time 8 -o /dev/null -w "%{http_code}" "$1" 2>/dev/null; }
http_get()  { curl -sk --max-time 8 "$1" 2>/dev/null; }

SCOPE_REGEX='dropbox\.com|dropboxapi\.com|dropboxbusiness\.com|hellosign\.com|dash\.ai'

scope_check() {
    local host="${1#https://}"; host="${host#http://}"; host="${host%%/*}"
    echo "$host" | grep -qE "$SCOPE_REGEX"
}

setup() {
    mkdir -p "$OUT"/{critical,high,medium,js,api,sign,dash,nuclei}
    touch "$OUT"/{alerts.txt,findings.txt}
    ok "Investigation output: $OUT/"
}

# P1 — Takeovers
phase_takeovers() {
    phase "P1 · CRITICAL — Subdomain Takeover Verification"
    local REPORT="$OUT/critical/takeovers.txt"
    echo "Takeover Check — $(date -u)" > "$REPORT"

    [[ ! -f "$TAKEOVERS" ]] && { note "No takeover file"; return; }

    while IFS= read -r line; do
        host=$(echo "$line" | awk '{print $1}')
        [[ -z "$host" ]] && continue
        scope_check "$host" || continue

        code=$(http_code "https://$host")
        echo "Host: $host → HTTP $code" | tee -a "$REPORT"

        body=$(http_get "https://$host")
        if echo "$body" | grep -qiE "NoSuchDistribution|there isn't a github pages|not found|no site"; then
            finding "POTENTIAL TAKEOVER: $host"
        fi
    done < "$TAKEOVERS"

    ok "Takeover checks complete"
}

# P2 — JS Secrets
phase_js() {
    phase "P2 · HIGH — JS Secrets Review"
    local REPORT="$OUT/js/js_review.txt"

    if [ -f "$JS_FINDINGS" ]; then
        info "High/Critical findings from JS extractor:"
        jq -r '.[] | select(.severity == "CRITICAL" or .severity == "HIGH") | "\(.severity): \(.desc) → \(.value)"' "$JS_FINDINGS" | tee -a "$REPORT"
        finding "Review $JS_FINDINGS for Dropbox sl. tokens and secrets"
    else
        note "No JS findings.json found"
    fi
    ok "JS review done"
}

# P3 — API Deep Dive
phase_api() {
    phase "P3 · HIGH — API Surface Investigation"
    local REPORT="$OUT/api/api_deep.txt"
    local BASE="https://api.dropboxapi.com"

    info "Testing key endpoints..."
    for ep in "/2/check/app" "/2/users/get_current_account" "/2/files/list_folder"; do
        code=$(http_code "$BASE$ep")
        echo "[$code] $BASE$ep" | tee -a "$REPORT"
        [[ "$code" == "200" ]] && finding "UNAUTHENTICATED API ACCESS: $BASE$ep"
    done

    ok "API investigation complete"
}

# P4 — CORS
phase_cors() {
    phase "P4 · MEDIUM — CORS & Security Headers"
    local REPORT="$OUT/medium/cors.txt"

    [[ ! -f "$LIVE_HOSTS" ]] && return

    while IFS= read -r url; do
        scope_check "$url" || continue
        resp=$(curl -si -H "Origin: https://evil.com" "$url" 2>/dev/null)
        if echo "$resp" | grep -qi "access-control-allow-origin.*evil"; then
            finding "CORS WILDCARD/REFLECTION: $url"
        fi
    done < "$LIVE_HOSTS"

    ok "CORS checks done"
}

# P5 — Dropbox Sign
phase_sign() {
    phase "P5 · HIGH — Dropbox Sign Investigation"
    local REPORT="$OUT/sign/dropbox_sign.txt"
    echo "Dropbox Sign checks — $(date -u)" > "$REPORT"
    # Add more endpoints as needed
    ok "Dropbox Sign review complete"
}

# P6 — Nuclei
phase_nuclei() {
    phase "P6 — Nuclei Targeted Scan"
    local DIR="$OUT/nuclei"
    mkdir -p "$DIR"

    if command -v nuclei &>/dev/null; then
        nuclei -l "$LIVE_HOSTS" -t exposures/ -t misconfiguration/ -t takeovers/ -rate-limit 15 -silent -o "$DIR/findings.txt" 2>/dev/null
        ok "Nuclei: $(count "$DIR/findings.txt") findings"
    fi
}

generate_report() {
    phase "Final Report Generation"
    local RPT="$OUT/investigation_report.md"

    cat > "$RPT" << EOF
# Dropbox Intigriti Investigation Report
**Date:** $(date -u)
**Findings:** $(count "$OUT/findings.txt")

## High Priority
$(cat "$OUT/findings.txt" 2>/dev/null || echo "None")

## Next Steps
- Validate all CRITICAL/HIGH findings
- Prepare PoCs
- Submit on Intigriti
EOF
    ok "Report → $RPT"
}

# Entry Point
banner
setup

if [[ "$PHASE_FILTER" == "all" || "$PHASE_FILTER" == "takeovers" ]]; then phase_takeovers; fi
if [[ "$PHASE_FILTER" == "all" || "$PHASE_FILTER" == "js" ]]; then phase_js; fi
if [[ "$PHASE_FILTER" == "all" || "$PHASE_FILTER" == "api" ]]; then phase_api; fi
if [[ "$PHASE_FILTER" == "all" || "$PHASE_FILTER" == "cors" ]]; then phase_cors; fi
if [[ "$PHASE_FILTER" == "all" || "$PHASE_FILTER" == "sign" ]]; then phase_sign; fi
if [[ "$PHASE_FILTER" == "all" || "$PHASE_FILTER" == "nuclei" ]]; then phase_nuclei; fi

generate_report

echo -e "\n${G}${BOLD}Investigation complete! Check $OUT/${NC}"
