#!/bin/bash
# ============================================================
#  Dropbox Intigriti Bug Hunt — Automated Recon Framework (Full)
#  Usage: ./recon.sh <target_domain> [phase]
#  Phases: all | sub | dns | http | urls | js | ports | vulns | api | shots | report
#
#  Example: ./recon.sh dropbox.com all
# ============================================================

TARGET="${1:-dropbox.com}"
PHASE="${2:-all}"
STAMP=$(date +%Y%m%d_%H%M%S)
OUT="recon_${TARGET}_${STAMP}"
THREADS=15
RATE=20

_GOPATH=$(go env GOPATH 2>/dev/null || echo "$HOME/go")
export PATH="$PATH:$_GOPATH/bin:$HOME/go/bin:/usr/local/go/bin:/go/bin"

R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'
B='\033[0;34m'; C='\033[0;36m'; NC='\033[0m'

banner() {
    echo -e "${C}
╔══════════════════════════════════════════════════════════╗
║  Dropbox Bug Hunt ·· Intigriti ·· Recon Engine (Full)   ║
║  Target  : ${TARGET}
║  Output  : ${OUT}
║  Program : app.intigriti.com/programs/dropbox           ║
╚══════════════════════════════════════════════════════════╝${NC}"
}

info()  { echo -e "${Y}  [*] $1${NC}"; }
ok()    { echo -e "${G}  [+] $1${NC}"; }
alert() { echo -e "${R}  [!] $1${NC}"; }
phase() { echo -e "\n${B}[◆] Phase: $1${NC}"; }
count() { wc -l < "$1" 2>/dev/null || echo 0; }

check_deps() {
    REQUIRED=(subfinder assetfinder dnsx httpx waybackurls gau katana nuclei nmap curl python3 jq)
    MISSING=()
    for cmd in "${REQUIRED[@]}"; do
        command -v "$cmd" &>/dev/null || MISSING+=("$cmd")
    done
    if [ ${#MISSING[@]} -gt 0 ]; then
        alert "Missing tools: ${MISSING[*]}"
        alert "Install them before running."
        exit 1
    fi
    ok "Core dependencies present"
}

setup_dirs() {
    mkdir -p "$OUT"/{subdomains,dns,http,urls,js,ports,vulns,api,screenshots,reports}
    ok "Output directory created: $OUT/"
}

SCOPE_REGEX="dropbox\.com|dropboxapi\.com|dropboxbusiness\.com|dropboxusercontent\.com|hellosign\.com|dash\.ai"

# ════════════════════════════════════════════════════════════
phase_subdomains() {
    phase "Subdomain Enumeration"
    local DIR="$OUT/subdomains"

    info "Running subfinder + assetfinder + crt.sh..."
    subfinder -d "$TARGET" -silent -all -o "$DIR/subfinder.txt" 2>/dev/null
    assetfinder --subs-only "$TARGET" > "$DIR/assetfinder.txt" 2>/dev/null

    curl -s "https://crt.sh/?q=%25.$TARGET&output=json" | jq -r '.[].name_value' 2>/dev/null | sed 's/\*\.//g' | tr ',' '\n' | sort -u > "$DIR/crtsh.txt"

    cat > "$DIR/known_dropbox.txt" << 'EOF'
www.dropbox.com api.dropboxapi.com content.dropboxapi.com notify.dropboxapi.com dl.dropboxusercontent.com
paper.dropbox.com sign.dropbox.com hellosign.com dash.dropbox.com dash.ai
EOF

    cat "$DIR"/*.txt 2>/dev/null | grep -E "$SCOPE_REGEX" | sort -u > "$DIR/all.txt"
    ok "$(count "$DIR/all.txt") in-scope subdomains found"
}

phase_dns() {
    phase "DNS Resolution & Takeover Check"
    local DIR="$OUT/dns"
    local SUB="$OUT/subdomains/all.txt"

    dnsx -l "$SUB" -silent -a -cname -resp -o "$DIR/resolved.txt" 2>/dev/null
    awk '{print $1}' "$DIR/resolved.txt" | sort -u > "$DIR/live_hosts.txt"

    # Takeover candidates
    grep -E '(\.elb\.amazonaws\.com|\.cloudfront\.net|github\.io|netlify\.app|vercel\.app|zendesk\.com)' "$DIR/resolved.txt" > "$DIR/takeover_candidates.txt" 2>/dev/null
    local tc=$(count "$DIR/takeover_candidates.txt")
    [ "$tc" -gt 0 ] && alert "$tc potential takeover candidates → dns/takeover_candidates.txt"

    ok "$(count "$DIR/live_hosts.txt") live hosts"
}

phase_http() {
    phase "HTTP Probing"
    local DIR="$OUT/http"
    httpx -l "$OUT/dns/live_hosts.txt" -silent -status-code -title -tech-detect \
        -follow-redirects -threads "$THREADS" -rate-limit "$RATE" -o "$DIR/all.txt" 2>/dev/null

    awk '{print $1}' "$DIR/all.txt" | sort -u > "$DIR/live_urls.txt"
    ok "$(count "$DIR/live_urls.txt") live HTTP endpoints"
}

phase_urls() {
    phase "URL Harvesting"
    local DIR="$OUT/urls"

    info "Wayback + gau + katana..."
    waybackurls "$TARGET" 2>/dev/null | sort -u > "$DIR/wayback.txt"
    gau "$TARGET" --threads 5 --blacklist png,jpg,gif,svg,woff,woff2,ttf,eot,ico,pdf -o "$DIR/gau.txt" 2>/dev/null
    katana -list "$OUT/http/live_urls.txt" -silent -depth 3 -js-crawl -o "$DIR/katana.txt" 2>/dev/null

    cat "$DIR"/*.txt 2>/dev/null | grep -vE '\.(png|jpg|gif|svg|ico|woff|ttf|pdf|css)$' | sort -u > "$DIR/all.txt"
    grep -E '\?[^=]+=' "$DIR/all.txt" > "$DIR/parameterized.txt" 2>/dev/null
    grep '\.js' "$DIR/all.txt" > "$OUT/js/js_urls.txt" 2>/dev/null

    ok "$(count "$DIR/all.txt") total unique URLs"
}

phase_js() {
    phase "JavaScript Analysis"
    local DIR="$OUT/js"
    mkdir -p "$DIR"

    if [ -s "$OUT/js/js_urls.txt" ]; then
        info "Downloading discovered JS files..."
        cat "$OUT/js/js_urls.txt" | httpx -silent -mc 200 -o /dev/null -silent 2>/dev/null | \
        xargs -P 8 -I {} sh -c 'curl -s --max-time 12 "{}" -o "$DIR/$(echo {} | md5sum | cut -d" " -f1).js"' 2>/dev/null
    fi

    if [ -f js_extractor.py ]; then
        info "Running js_extractor.py..."
        python3 js_extractor.py "$DIR" --json "$DIR/findings.json" 2>&1 | tee "$DIR/findings.txt"
    else
        alert "js_extractor.py not found in current directory"
    fi
    ok "JS analysis complete"
}

phase_ports() {
    phase "Port Scanning"
    local DIR="$OUT/ports"
    nmap -iL "$OUT/dns/ips.txt" --top-ports 1000 -sV -T3 --open -oN "$DIR/nmap.txt" 2>/dev/null || true
    ok "Port scan complete"
}

phase_vulns() {
    phase "Vulnerability Scanning"
    local DIR="$OUT/vulns"

    nuclei -l "$OUT/http/live_urls.txt" -t exposures/ -t misconfiguration/ -t takeovers/ \
        -severity low,medium,high,critical -rate-limit 20 -silent -o "$DIR/nuclei.txt" 2>/dev/null

    ok "Nuclei scan: $(count "$DIR/nuclei.txt") findings"
}

phase_api() {
    phase "Dropbox API Surface Probe"
    local DIR="$OUT/api"
    mkdir -p "$DIR"

    local API_BASE="https://api.dropboxapi.com"
    local WWW_BASE="https://www.dropbox.com"

    info "Probing key Dropbox API & OAuth endpoints..."

    local ENDPOINTS=(
        "/2/check/app" "/2/check/user" "/2/users/get_current_account"
        "/oauth2/authorize" "/oauth2/token" "/.well-known/openid-configuration"
        "/2/files/list_folder" "/2/sharing/list_shared_links"
    )

    for ep in "${ENDPOINTS[@]}"; do
        local code
        code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 8 "$API_BASE$ep" 2>/dev/null)
        printf "  [%s] %s%s\n" "$code" "$API_BASE" "$ep" | tee -a "$DIR/probe.txt"
        [[ "$code" == "200" ]] && alert "UNAUTHENTICATED ACCESS: $API_BASE$ep"
        sleep 0.25
    done

    ok "API probe complete → $DIR/"
}

phase_screenshots() {
    phase "Screenshots"
    if command -v gowitness &>/dev/null; then
        gowitness file -f "$OUT/http/live_urls.txt" --destination "$OUT/screenshots/" --threads 5 2>/dev/null || true
        ok "Screenshots taken"
    else
        note "gowitness not installed — skipping screenshots"
    fi
}

generate_report() {
    phase "Generating Summary Report"
    local RPT="$OUT/reports/summary.md"

    cat > "$RPT" << EOF
# Dropbox Intigriti Recon Report
**Target:** $TARGET
**Date:** $(date -u)

## Statistics
- Subdomains: $(count "$OUT/subdomains/all.txt")
- Live Hosts: $(count "$OUT/dns/live_hosts.txt")
- Live URLs: $(count "$OUT/http/live_urls.txt")
- JS Findings: See $OUT/js/findings.json
- Takeover Candidates: $(count "$OUT/dns/takeover_candidates.txt")
- Nuclei Findings: $(count "$OUT/vulns/nuclei.txt")

## Next Steps
Run: ./investigate_dropbox.sh $OUT
EOF
    ok "Full report → $RPT"
}

# ════════════════════════════════════════════════════════════
banner
check_deps
setup_dirs

case "$PHASE" in
    all)
        phase_subdomains
        phase_dns
        phase_http
        phase_urls
        phase_js
        phase_ports
        phase_vulns
        phase_api
        phase_screenshots
        generate_report
        ;;
    sub)     phase_subdomains ;;
    dns)     phase_dns ;;
    http)    phase_http ;;
    urls)    phase_urls ;;
    js)      phase_js ;;
    ports)   phase_ports ;;
    vulns)   phase_vulns ;;
    api)     phase_api ;;
    shots)   phase_screenshots ;;
    report)  generate_report ;;
    *)
        alert "Unknown phase: $PHASE"
        echo "Valid phases: all, sub, dns, http, urls, js, ports, vulns, api, shots, report"
        exit 1
        ;;
esac

echo -e "\n${G}╔══════════════════════════════════════════════════╗"
echo -e   "║  Recon complete! Results in: $OUT               ║"
echo -e   "║  Next: ./investigate_dropbox.sh $OUT            ║"
echo -e   "╚══════════════════════════════════════════════════╝${NC}\n"
