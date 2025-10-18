#!/bin/bash
set -euo pipefail

# Client Configuration Variables
# ==============================

# Target URL to send packets to
URL="https://broken-data-test.digizuite.rocks:443"

# Number of parallel threads
THREADS=5

# Number of HTTP requests each thread should send
REQUESTS_PER_THREAD=100

# Number of packets to include in each HTTP request
# NOTE: Mutually exclusive with TARGET_REQUEST_SIZE - leave empty to use TARGET_REQUEST_SIZE instead
PACKETS_PER_REQUEST=""

# Target size for each HTTP request in bytes (automatically calculates packets needed)
# NOTE: Mutually exclusive with PACKETS_PER_REQUEST - only used if PACKETS_PER_REQUEST is empty
# Example: 10485760 = ~10 MB
TARGET_REQUEST_SIZE="10485760"

# Size of payload in each packet (bytes)
PACKET_PAYLOAD_SIZE=1024

# Maximum size of HTTP request body (bytes) - leave empty for no limit
MAX_REQUEST_SIZE=""

# Delay between requests in milliseconds - leave empty for no delay
DELAY_MS=""

# Request timeout in seconds - leave empty for default (30s)
TIMEOUT_SECS=""

# Simulation Settings (for testing)
# ---------------------------------
# Simulate packet drops (0-100 percent) - leave empty to disable
SIMULATE_DROP_PERCENT=""

# Simulate packet corruption via bad CRC (0-100 percent) - leave empty to disable
SIMULATE_CORRUPT_PERCENT=""

# Simulate duplicate packets (0-100 percent) - leave empty to disable
SIMULATE_DUPLICATE_PERCENT=""

# Simulate truncated packets (0-100 percent) - leave empty to disable
SIMULATE_TRUNCATE_PERCENT=""

# Cloudflare Testing Settings
# ---------------------------
# Override DNS resolution to connect to a specific IP address
# NOTE: Mutually exclusive with CLOUDFLARE_REGION
# Example: "104.16.123.45"
TARGET_IP=""

# Use Cloudflare region from local-ip-ranges.csv
# NOTE: Mutually exclusive with TARGET_IP
# Example: "Portland", "Amsterdam", "US-OR"
CLOUDFLARE_REGION=""

# Print Cloudflare datacenter info before running test (true/false)
PRINT_COLO=true

# HTTPS Settings
# -------------
# Accept invalid HTTPS certificates (useful for testing with staging certificates)
ACCEPT_INVALID_CERTS=false

# ==============================
# Run the client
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

CMD="$BINARY client --url \"$URL\" --threads $THREADS --requests-per-thread $REQUESTS_PER_THREAD"

# Add packet size configuration (mutually exclusive)
if [ -n "$PACKETS_PER_REQUEST" ]; then
    CMD="$CMD --packets-per-request $PACKETS_PER_REQUEST"
elif [ -n "$TARGET_REQUEST_SIZE" ]; then
    CMD="$CMD --target-request-size $TARGET_REQUEST_SIZE"
else
    echo "Error: Either PACKETS_PER_REQUEST or TARGET_REQUEST_SIZE must be set"
    exit 1
fi

CMD="$CMD --packet-payload-size $PACKET_PAYLOAD_SIZE"

# Add optional parameters
[ -n "$MAX_REQUEST_SIZE" ] && CMD="$CMD --max-request-size $MAX_REQUEST_SIZE"
[ -n "$DELAY_MS" ] && CMD="$CMD --delay-ms $DELAY_MS"
[ -n "$TIMEOUT_SECS" ] && CMD="$CMD --timeout-secs $TIMEOUT_SECS"

# Add simulation parameters
[ -n "$SIMULATE_DROP_PERCENT" ] && CMD="$CMD --simulate-drop-percent $SIMULATE_DROP_PERCENT"
[ -n "$SIMULATE_CORRUPT_PERCENT" ] && CMD="$CMD --simulate-corrupt-percent $SIMULATE_CORRUPT_PERCENT"
[ -n "$SIMULATE_DUPLICATE_PERCENT" ] && CMD="$CMD --simulate-duplicate-percent $SIMULATE_DUPLICATE_PERCENT"
[ -n "$SIMULATE_TRUNCATE_PERCENT" ] && CMD="$CMD --simulate-truncate-percent $SIMULATE_TRUNCATE_PERCENT"

# Add Cloudflare testing parameters (mutually exclusive)
if [ -n "$TARGET_IP" ] && [ -n "$CLOUDFLARE_REGION" ]; then
    echo "Error: TARGET_IP and CLOUDFLARE_REGION are mutually exclusive"
    exit 1
fi
[ -n "$TARGET_IP" ] && CMD="$CMD --target-ip \"$TARGET_IP\""
[ -n "$CLOUDFLARE_REGION" ] && CMD="$CMD --cloudflare-region \"$CLOUDFLARE_REGION\""

# Add boolean flags
[ "$PRINT_COLO" = true ] && CMD="$CMD --print-colo"
[ "$ACCEPT_INVALID_CERTS" = true ] && CMD="$CMD --accept-invalid-certs"

echo "Running: $CMD"
eval $CMD
