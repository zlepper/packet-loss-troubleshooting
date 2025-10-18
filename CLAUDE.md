# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

A Rust-based network packet troubleshooting tool for detecting packet loss, corruption, and network anomalies. The tool uses binary packet encoding with CRC32 validation and magic boundary markers (0xDEADBEEF/0xBEEFDEAD) for reliable detection of network issues.

Primary use case: Testing Cloudflare's packet delivery reliability across different geographic regions and edge servers.

## Build and Run Commands

```bash
# Build
cargo build
cargo build --release

# Run tests
cargo test

# Run server (receives and analyzes packets) - HTTP mode
cargo run -- server --port 8080

# Run server - HTTPS mode with Let's Encrypt (defaults to staging, requires domain and email)
cargo run -- server \
  --https \
  --domain your-domain.com \
  --email your-email@example.com

# Run server - HTTPS with custom certificate cache directory
cargo run -- server \
  --https \
  --domain your-domain.com \
  --email your-email@example.com \
  --cert-cache-dir ./my-certs

# Run server - HTTPS with Let's Encrypt PRODUCTION (use after testing with staging)
cargo run -- server \
  --https \
  --domain your-domain.com \
  --email your-email@example.com \
  --acme-production

# Run client (sends test packets) - using packets-per-request
cargo run -- client \
  --url http://localhost:8080 \
  --threads 4 \
  --requests-per-thread 100 \
  --packets-per-request 10 \
  --packet-payload-size 1024

# Run client - test HTTPS server with staging certificates (accept invalid certs)
cargo run -- client \
  --url https://your-domain.com \
  --threads 4 \
  --requests-per-thread 100 \
  --packets-per-request 10 \
  --accept-invalid-certs

# Run client - using target-request-size (auto-calculates packets needed for ~10 MB requests)
cargo run -- client \
  --url http://localhost:8080 \
  --threads 4 \
  --requests-per-thread 100 \
  --target-request-size 10485760 \
  --packet-payload-size 1024

# Test specific Cloudflare edge server IP
cargo run -- client \
  --url https://your-domain.com/endpoint \
  --target-ip 104.16.123.45 \
  --threads 4 \
  --requests-per-thread 100

# Test Cloudflare region (uses local-ip-ranges.csv)
cargo run -- client \
  --url https://your-domain.com/endpoint \
  --cloudflare-region "Portland" \
  --threads 4

# Verify Cloudflare datacenter before testing (prints /cdn-cgi/trace info)
cargo run -- client \
  --url https://your-domain.com/endpoint \
  --target-ip 104.16.123.45 \
  --print-colo \
  --threads 4

# Simulate network issues for testing
cargo run -- client \
  --url http://localhost:8080 \
  --threads 1 \
  --requests-per-thread 10 \
  --packets-per-request 20 \
  --simulate-drop-percent 10 \
  --simulate-corrupt-percent 5
```

## Architecture

### Module Structure

- **src/main.rs**: CLI entry point, uses clap for argument parsing
- **src/packet.rs**: Binary packet format (encode/decode), CRC32 validation, boundary marker detection
- **src/server.rs**: HTTP/HTTPS server (hyper + rustls-acme), receives packets, detects gaps/corruption/duplicates, supports Let's Encrypt auto-provisioning
- **src/client.rs**: Multi-threaded HTTP client (reqwest), sends packets with configurable DNS override
- **src/analysis.rs**: Statistics tracking for both server and client (latency, throughput, loss percentage)

### Key Design Patterns

**Binary Packet Format**: Each packet contains:
- START_MAGIC (0xDEADBEEF)
- Stream ID (UUID) - groups packets from the same test run
- Sequence ID (u64) - unique packet number within stream
- Total packets (u64) - expected count
- Timestamp (u64) - creation time in nanoseconds
- Payload length (u32)
- Payload (configurable size)
- CRC32 checksum (u32) - validates everything before it
- END_MAGIC (0xBEEFDEAD)

**Streaming Parser**: `PacketParser` in src/packet.rs buffers incoming data and extracts packets by searching for magic markers. Handles partial packets, garbage data, and corruption gracefully.

**DNS Override**: The client can override DNS resolution via `--target-ip` (single IP) or `--cloudflare-region` (multiple IPs from CSV). This allows testing specific Cloudflare edge servers while maintaining correct Host headers.

**Datacenter Verification**: The `--print-colo` flag fetches Cloudflare's `/cdn-cgi/trace` endpoint before running tests to display which datacenter is being hit (colo code, location, IP, etc.). This helps verify that DNS overrides are working correctly and you're hitting the expected edge server.

**HTTPS with Let's Encrypt**: The server supports automatic HTTPS certificate provisioning via Let's Encrypt using the `rustls-acme` crate. When `--https` is enabled, the server:
- Automatically obtains TLS certificates via ACME HTTP-01 challenge
- Caches certificates to disk for reuse (default: `./certs/`)
- Binds to port 443 for HTTPS traffic
- Handles automatic certificate renewal
- Defaults to Let's Encrypt staging environment for safety (prevents rate limiting during testing)
- Use `--acme-production` flag to switch to production certificates
- Uses tokio-to-futures compatibility layer to bridge rustls-acme (futures-io) with hyper (tokio-io)

**Pseudo-Random Simulation**: Client uses deterministic pseudo-random generation (based on sequence ID and thread ID) to simulate packet drops, corruption, duplication, and truncation. This ensures reproducible test scenarios.

**Thread-Safe Statistics**: Both `ServerAnalyzer` and `ClientAnalyzer` use Arc<Mutex<>> to safely aggregate statistics from multiple threads.

## Important Implementation Details

- All multi-byte values in packets use big-endian encoding (`to_be_bytes()`, `from_be_bytes()`)
- CRC32 checksum covers everything from START_MAGIC through the payload (excludes CRC itself and END_MAGIC)
- Server responds with JSON containing `RequestStats` (packets_received, packets_expected, packets_missing, packets_corrupted)
- Client uses rustls for HTTPS (no native-tls dependency)
- The `detect_sequence_gaps()` function in src/server.rs detects missing packets by analyzing sequence ID ranges
- Client supports two mutually exclusive ways to control request size:
  - `--packets-per-request N`: Explicitly specify number of packets per request
  - `--target-request-size BYTES`: Automatically calculates packets needed to reach target size (accounting for 56-byte packet overhead)

## Testing Strategy

The codebase has comprehensive unit tests covering:
- Packet encoding/decoding round-trips
- Corruption detection (CRC, magic markers)
- Partial packet buffering
- Sequence gap detection
- Pseudo-random simulation determinism

Run tests before making changes to packet format or parsing logic.
