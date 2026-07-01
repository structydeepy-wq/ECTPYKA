#!/usr/bin/env python3
"""
js_extractor.py — JavaScript Secret & Endpoint Hunter (Dropbox/Intigriti)
Usage: python3 js_extractor.py <directory_or_file> [--json output.json]

Enhanced for Dropbox bug bounty:
- Stronger Dropbox token/app key patterns
- Better performance notes for large JS dumps
- Additional patterns (shared links, API args, OAuth, etc.)
- Improved false-positive filtering
"""

import os
import re
import sys
import json
import hashlib
from pathlib import Path
from dataclasses import dataclass
from typing import List, Dict, Optional
from collections import defaultdict

# ── ANSI colours ────────────────────────────────────────────
R  = "\033[0;31m";  G = "\033[0;32m";  Y = "\033[1;33m"
B  = "\033[0;34m";  C = "\033[0;36m"; NC = "\033[0m"; BOLD = "\033[1m"

# ── Pattern registry ─────────────────────────────────────────
PATTERNS: Dict[str, Dict] = {

    # ── Critical ──────────────────────────────────────────────
    "dropbox_access_token": {
        "regex": r'\bsl\.[A-Za-z0-9_-]{100,}',
        "severity": "CRITICAL",
        "desc": "Dropbox API Access Token (sl.*)",
    },
    "dropbox_app_secret": {
        "regex": r'(?i)(dropbox[_\-]?app[_\-]?secret|dropbox[_\-]?secret|dbx[_\-]?secret|DROPBOX_SECRET)[^\S\r\n]*[:=][^\S\r\n]*["\x27]([A-Za-z0-9]{15,32})["\x27]',
        "group": 2,
        "severity": "CRITICAL",
        "desc": "Dropbox App Secret",
    },
    "aws_access_key": {
        "regex": r'\bAKIA[0-9A-Z]{16}\b',
        "severity": "CRITICAL",
        "desc": "AWS Access Key ID",
    },
    "aws_secret_key": {
        "regex": r'(?i)aws.{0,25}(secret|key)[^\S\r\n]*[:=][^\S\r\n]*["\x27]?([A-Za-z0-9/+=]{40})',
        "group": 2,
        "severity": "CRITICAL",
        "desc": "AWS Secret Access Key",
    },
    "private_key_pem": {
        "regex": r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----',
        "severity": "CRITICAL",
        "desc": "Embedded Private Key",
    },
    "jwt_token": {
        "regex": r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
        "severity": "CRITICAL",
        "desc": "JSON Web Token (live?)",
    },

    # ── High ──────────────────────────────────────────────────
    "dropbox_app_key": {
        "regex": r'(?i)(dropbox[_\-]?app[_\-]?key|dropbox[_\-]?key|dbx[_\-]?key|DROPBOX_APP_KEY|dropbox_client_id|client_id)[^\S\r\n]*[:=][^\S\r\n]*["\x27]([A-Za-z0-9]{15})["\x27]',
        "group": 2,
        "severity": "HIGH",
        "desc": "Dropbox App Key / Client ID",
    },
    "dropbox_oauth_token": {
        "regex": r'(?i)(dropbox[_\-]?oauth|dbx[_\-]?oauth[_\-]?token|dropbox[_\-]?refresh[_\-]?token|DROPBOX_TOKEN)[^\S\r\n]*[:=][^\S\r\n]*["\x27]([A-Za-z0-9._\-]{20,})["\x27]',
        "group": 2,
        "severity": "HIGH",
        "desc": "Dropbox OAuth / Refresh Token",
    },
    "dropbox_team_token": {
        "regex": r'(?i)(team[_\-]?token|business[_\-]?token|admin[_\-]?token)[^\S\r\n]*[:=][^\S\r\n]*["\x27](sl\.[A-Za-z0-9_\-]{20,})["\x27]',
        "group": 2,
        "severity": "HIGH",
        "desc": "Dropbox Team / Admin Token",
    },
    "oauth_client_secret": {
        "regex": r'(?i)(client_secret|secret)[^\S\r\n]*[:=][^\S\r\n]*["\x27]([A-Za-z0-9._-]{20,})["\x27]',
        "group": 2,
        "severity": "HIGH",
        "desc": "OAuth Client Secret",
    },
    "google_api_key": {
        "regex": r'\bAIza[0-9A-Za-z\-_]{35}\b',
        "severity": "HIGH",
        "desc": "Google API Key",
    },

    # ── Medium ────────────────────────────────────────────────
    "dropbox_shared_link": {
        "regex": r'(?i)(dropbox\.com/s/[A-Za-z0-9_-]{10,}|dl\.dropboxusercontent\.com/s/[^"\s]+)',
        "severity": "MEDIUM",
        "desc": "Dropbox Shared Link (potential IDOR/leak)",
    },
    "dropbox_api_arg": {
        "regex": r'Dropbox-API-Arg["\']?\s*[:=]\s*["\']([^"\']{20,})',
        "group": 1,
        "severity": "MEDIUM",
        "desc": "Dropbox-API-Arg header value",
    },
    "dropbox_webhook_secret": {
        "regex": r'(?i)(webhook[_\-]?secret|verify[_\-]?token|DROPBOX_WEBHOOK)[^\S\r\n]*[:=][^\S\r\n]*["\x27]([A-Za-z0-9\-_]{16,})["\x27]',
        "group": 2,
        "severity": "MEDIUM",
        "desc": "Dropbox Webhook Secret / Verify Token",
    },
    "generic_secret": {
        "regex": r'(?i)(secret[_\-]?key|client[_\-]?secret|api[_\-]?secret)[^\S\r\n]*[:=][^\S\r\n]*["\x27]([A-Za-z0-9\-_!@#$%^&*()+]{16,})["\x27]',
        "group": 2,
        "severity": "MEDIUM",
        "desc": "Generic Secret Key",
    },
    "generic_api_key": {
        "regex": r'(?i)(api[_\-]?key|apikey|x[_\-]?api[_\-]?key)[^\S\r\n]*[:=][^\S\r\n]*["\x27]([A-Za-z0-9\-_]{20,})["\x27]',
        "group": 2,
        "severity": "MEDIUM",
        "desc": "Generic API Key",
    },
    "hardcoded_password": {
        "regex": r'(?i)(password|passwd|pwd)[^\S\r\n]*[:=][^\S\r\n]*["\x27]([^"\x27\s]{8,})["\x27]',
        "group": 2,
        "severity": "MEDIUM",
        "desc": "Hardcoded Password",
    },
    "s3_bucket": {
        "regex": r'[a-z0-9][a-z0-9\-]{2,62}\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com',
        "severity": "MEDIUM",
        "desc": "S3 Bucket URL",
    },
    "internal_ip": {
        "regex": r'https?://(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)[0-9.]+(?::\d+)?',
        "severity": "MEDIUM",
        "desc": "Internal IP Address URL",
    },
    "debug_enabled": {
        "regex": r'(?i)(debug|debugMode|isDebug|REACT_APP_DEBUG)[^\S\r\n]*[:=][^\S\r\n]*(?:true|1|"true"|"1")',
        "severity": "MEDIUM",
        "desc": "Debug Mode Enabled",
    },
    "admin_endpoint": {
        "regex": r'["\x27](/(?:admin|dashboard|internal|superuser|management|backoffice)[^"\x27\s]*)["\x27]',
        "group": 1,
        "severity": "MEDIUM",
        "desc": "Admin / Internal Endpoint",
    },

    # ── Low / Informational ───────────────────────────────────
    "dropbox_api_endpoint": {
        "regex": r'["\x27]((?:/2/|https://api\.dropboxapi\.com/2/)(?:files|auth|sharing|team|users|paper|dropbox|check)[^"\x27\s<>]*)["\x27]',
        "group": 1,
        "severity": "LOW",
        "desc": "Dropbox API v2 Endpoint",
    },
    "dropbox_oauth_endpoint": {
        "regex": r'["\x27](/oauth2/(?:authorize|token|revoke)[^"\x27\s<>]*)["\x27]',
        "group": 1,
        "severity": "LOW",
        "desc": "Dropbox OAuth Endpoint",
    },
    "api_endpoint": {
        "regex": r'["\x27](/(?:api|v[0-9]+|rest|graphql|_api)[^"\x27\s<>]*)["\x27]',
        "group": 1,
        "severity": "LOW",
        "desc": "API Endpoint Path",
    },
    "third_party_url": {
        "regex": r'https?://(?!dropbox\.com|dropboxapi\.com|dropboxbusiness\.com|dropboxusercontent\.com|dropboxstatic\.com|akamaized\.net|cloudfront\.net|fastly\.net|edgecastcdn\.net)[a-z0-9.\-]+\.[a-z]{2,}(?:/[^\s"\'<>]*)',
        "severity": "LOW",
        "desc": "Third-party URL (potential leak target)",
    },
    "environment_var": {
        "regex": r'process\.env\.[A-Z_]{5,}',
        "severity": "LOW",
        "desc": "process.env reference",
    },
}

# ── Noise filter ─────────────────────────────────────────────
FALSE_POSITIVE_VALUES = {
    "example", "placeholder", "your-key-here", "xxxxx", "xxxxxxx",
    "insert", "changeme", "todo", "fixme", "test", "dummy",
    "00000000", "11111111", "aaaaaaaa", "null", "undefined",
    "localhost", "127.0.0.1", "0.0.0.0",
    # Dropbox SDK demo keys
    "YOUR_APP_KEY", "YOUR_ACCESS_TOKEN", "<YOUR_APP_KEY>",
    "sl.YOUR_ACCESS_TOKEN_HERE", "sl.example", "test_sl.",
}

FALSE_POSITIVE_PATTERNS = [
    r'^[a-f0-9]{40}$',          # git SHA
    r'^[0-9\.]+$',              # version number
    r'^\$\{',                   # template literal
    r'<%=',                     # template tag
    r'^#[0-9a-fA-F]{6}$',       # hex color
    r'^sl\.(test|example|demo)',# Dropbox demo tokens
]

_FP_RE = [re.compile(p) for p in FALSE_POSITIVE_PATTERNS]


@dataclass
class Finding:
    pattern_name: str
    desc: str
    severity: str
    value: str
    file: str
    line: int
    context: str = ""

    @property
    def fingerprint(self) -> str:
        return hashlib.md5(f"{self.pattern_name}:{self.value}".encode()).hexdigest()


def is_false_positive(value: str) -> bool:
    v = value.strip().lower()
    if v in FALSE_POSITIVE_VALUES or value.strip() in FALSE_POSITIVE_VALUES:
        return True
    if len(v) < 8:
        return True
    for fp_re in _FP_RE:
        if fp_re.match(v):
            return True
    return False


def analyze_file(filepath: Path) -> List[Finding]:
    findings: List[Finding] = []
    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
        lines   = content.splitlines()
    except Exception:
        return findings

    for name, cfg in PATTERNS.items():
        try:
            for m in re.finditer(cfg["regex"], content, re.MULTILINE):
                group_idx = cfg.get("group", 0)
                try:
                    value = m.group(group_idx)
                except IndexError:
                    value = m.group(0)

                if not value or is_false_positive(value):
                    continue

                line_no = content[: m.start()].count("\n") + 1
                ctx_line = lines[line_no - 1].strip()[:120] if line_no <= len(lines) else ""

                findings.append(Finding(
                    pattern_name=name,
                    desc=cfg["desc"],
                    severity=cfg["severity"],
                    value=value[:200],
                    file=str(filepath),
                    line=line_no,
                    context=ctx_line,
                ))
        except re.error:
            continue

    return findings


def run(target: str) -> List[Finding]:
    path = Path(target)
    js_files: List[Path] = []

    if path.is_file():
        js_files = [path]
    elif path.is_dir():
        js_files = list(path.glob("**/*.js"))
        if len(js_files) > 300:
            print(f"{Y}[!] Large number of JS files ({len(js_files)}) — this may take time.{NC}")
    else:
        print(f"{R}Error: {target} is not a valid file or directory{NC}")
        sys.exit(1)

    if not js_files:
        print(f"{Y}No JS files found in {target}{NC}")
        return []

    print(f"{C}[*] Scanning {len(js_files)} JavaScript file(s)...{NC}\n")

    all_findings: List[Finding] = []
    for jsf in js_files:
        hits = analyze_file(jsf)
        all_findings.extend(hits)

    # Deduplicate
    seen: set = set()
    unique: List[Finding] = []
    for f in all_findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            unique.append(f)

    return unique


def print_report(findings: List[Finding]) -> None:
    SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    SEV_COLOUR = {"CRITICAL": R + BOLD, "HIGH": R, "MEDIUM": Y, "LOW": B}

    DISPLAY_CAP: Dict[str, Optional[int]] = {
        "CRITICAL": None,
        "HIGH":     None,
        "MEDIUM":   20,
        "LOW":      10,
    }

    by_sev: Dict[str, List[Finding]] = defaultdict(list)
    for f in findings:
        by_sev[f.severity].append(f)

    print(f"{BOLD}{'═'*60}{NC}")
    print(f"{BOLD}  JS EXTRACTOR — Dropbox/Intigriti Findings  {NC}")
    print(f"{BOLD}{'═'*60}{NC}")
    total = sum(len(group) for group in by_sev.values())
    for sev in SEV_ORDER:
        cnt = len(by_sev.get(sev, []))
        col = SEV_COLOUR[sev]
        print(f"  {col}{sev:<10}{NC}  {cnt}")
    print(f"  {'TOTAL':<10}  {total}")
    print(f"{BOLD}{'═'*60}{NC}\n")

    if total == 0:
        print(f"{G}No findings. JS files appear clean.{NC}")
        return

    for sev in SEV_ORDER:
        group = by_sev.get(sev, [])
        if not group:
            continue
        col = SEV_COLOUR[sev]
        print(f"\n{col}{'▌'*4}  [{sev}] — {len(group)} finding(s)  {'▌'*4}{NC}")

        by_type: Dict[str, List[Finding]] = defaultdict(list)
        for f in group:
            by_type[f.desc].append(f)

        cap = DISPLAY_CAP.get(sev, 10)
        for desc, items in by_type.items():
            print(f"\n  {BOLD}{desc}{NC}  ({len(items)} occurrence(s))")
            display_items = items if cap is None else items[:cap]
            for item in display_items:
                fname = os.path.basename(item.file)
                print(f"    {C}file{NC}: {fname}:{item.line}")
                print(f"    {C}val {NC}: {item.value[:80]}")
                if item.context:
                    print(f"    {C}ctx {NC}: {item.context[:80]}")
                print()
            if cap is not None and len(items) > cap:
                print(f"    … and {len(items)-cap} more (see JSON)\n")


def export_json(findings: List[Finding], out_path: str) -> None:
    data = [
        {
            "pattern":  f.pattern_name,
            "desc":     f.desc,
            "severity": f.severity,
            "value":    f.value,
            "file":     os.path.basename(f.file),
            "line":     f.line,
        }
        for f in findings
    ]
    with open(out_path, "w") as fh:
        json.dump(data, fh, indent=2)
    print(f"{G}[+] JSON report → {out_path}{NC}")


# ── CLI ──────────────────────────────────────────────────────
if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: python3 {sys.argv[0]} <directory_or_file> [--json output.json]")
        sys.exit(1)

    target_path = sys.argv[1]
    json_out: Optional[str] = None

    if "--json" in sys.argv:
        idx = sys.argv.index("--json")
        if idx + 1 < len(sys.argv):
            json_out = sys.argv[idx + 1]

    results = run(target_path)
    print_report(results)

    if json_out:
        export_json(results, json_out)
