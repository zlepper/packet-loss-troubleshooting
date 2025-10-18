#!/bin/bash
set -euo pipefail

# Server Configuration Variables
# ==============================

# Port to listen on (ignored if HTTPS is enabled, which uses 443)
PORT=80

# Enable HTTPS with Let's Encrypt (true/false)
HTTPS=true

# Domain name for Let's Encrypt certificate (required if HTTPS=true)
DOMAIN="broken-data-test.digizuite.rocks"

# Contact email for Let's Encrypt (required if HTTPS=true)
EMAIL=""

# Directory to cache Let's Encrypt certificates
CERT_CACHE_DIR="./certs"

# Use Let's Encrypt production environment (true/false)
# Set to false to use staging (recommended for testing to avoid rate limits)
ACME_PRODUCTION=false

# ==============================
# Run the server
# ==============================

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

CMD="$BINARY server --port $PORT --cert-cache-dir \"$CERT_CACHE_DIR\""

if [ "$HTTPS" = true ]; then
    if [ -z "$DOMAIN" ] || [ -z "$EMAIL" ]; then
        echo "Error: DOMAIN and EMAIL must be set when HTTPS=true"
        exit 1
    fi
    CMD="$CMD --https --domain \"$DOMAIN\" --email \"$EMAIL\""

    if [ "$ACME_PRODUCTION" = true ]; then
        CMD="$CMD --acme-production"
    fi
fi

echo "Running: $CMD"
eval $CMD
