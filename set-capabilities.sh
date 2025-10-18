#!/bin/bash
set -euo pipefail

# This script sets the CAP_NET_BIND_SERVICE capability on the binary,
# allowing it to bind to privileged ports (< 1024) without running as root.

# Check for binary in current folder first, then target/release
if [ -f "./cloudflare-troubleshooting" ]; then
    BINARY="./cloudflare-troubleshooting"
elif [ -f "./target/release/cloudflare-troubleshooting" ]; then
    BINARY="./target/release/cloudflare-troubleshooting"
else
    echo "Error: Binary not found"
    echo "Looked in: ./cloudflare-troubleshooting and ./target/release/cloudflare-troubleshooting"
    echo "Run 'cargo build --release' or copy the binary to this directory"
    exit 1
fi

echo "Setting CAP_NET_BIND_SERVICE capability on $BINARY"
sudo setcap cap_net_bind_service=+ep "$BINARY"

if [ $? -eq 0 ]; then
    echo "Success! The binary can now bind to ports < 1024"
    echo ""
    echo "Verify with: getcap $BINARY"
    getcap "$BINARY"
else
    echo "Failed to set capabilities"
    exit 1
fi
