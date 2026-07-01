#!/bin/bash
# ============================================================
#  Dropbox Intigriti Recon — Setup Script
#  Installs all tools needed for recon.sh + investigate.sh
# ============================================================

set -euo pipefail

echo -e "\033[1;36m
╔══════════════════════════════════════════════════════════╗
║  Dropbox Bug Bounty Recon Setup Tool                    ║
║  Installing dependencies...                              ║
╚══════════════════════════════════════════════════════════╝
\033[0m"

# Update system packages
echo "[*] Updating package lists..."
sudo apt update -qq

# Install base system dependencies
echo "[*] Installing system packages..."
sudo apt install -y curl wget git unzip jq python3 python3-pip python3-venv \
    chromium-browser nmap

# Install Go if not present
if ! command -v go &> /dev/null; then
    echo "[*] Installing Go..."
    GO_VERSION="1.22.5"
    wget -q https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz -O /tmp/go.tar.gz
    sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tar.gz
    echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
    export PATH=$PATH:/usr/local/go/bin
fi

# Install ProjectDiscovery tools
echo "[*] Installing ProjectDiscovery tools (subfinder, httpx, katana, nuclei)..."
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Install other Go tools
echo "[*] Installing additional tools..."
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest

# Install gowitness for screenshots (optional but useful)
echo "[*] Installing gowitness..."
go install -v github.com/sensepost/gowitness@latest

# Python dependencies (if any)
echo "[*] Setting up Python environment..."
python3 -m pip install --upgrade pip

echo -e "\n${GREEN}╔══════════════════════════════════════════════════════════╗"
echo -e "║  Setup Complete!                                        ║"
echo -e "║                                                         ║"
echo -e "║  Next steps:                                            ║"
echo -e "║  1. source ~/.bashrc                                    ║"
echo -e "║  2. ./recon.sh dropbox.com all                          ║"
echo -e "║  3. ./investigate_dropbox.sh <recon_dir>               ║"
echo -e "╚══════════════════════════════════════════════════════════╝${NC}"

echo -e "\nVerify tools:"
for tool in subfinder httpx katana nuclei assetfinder gau waybackurls dnsx gowitness; do
    if command -v "$tool" &> /dev/null; then
        echo -e "  ✅ $tool"
    else
        echo -e "  ❌ $tool (not found)"
    fi
done

echo -e "\nMake sure js_extractor.py is in the same directory as recon.sh"
