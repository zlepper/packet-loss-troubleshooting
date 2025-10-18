# Cloudflare Troubleshooting Tool

A Rust-based network packet troubleshooting tool designed to detect packet loss, corruption, and network anomalies. Built with binary packet encoding, CRC32 validation, and boundary markers for reliable detection of network issues.

## Features

- **Binary packet format** with magic boundary markers (0xDEADBEEF/0xBEEFDEAD)
- **CRC32 checksums** for corruption detection
- **Multi-threaded client** for parallel request sending
- **Configurable packet batching** - multiple packets per HTTP request
- **Detailed statistics** tracking packet loss, duplicates, latency, and throughput
- **Real-time monitoring** of packet reception

## Packet Format

Each packet contains:
- Stream ID (UUID) - groups packets belonging to the same test
- Sequence ID - unique number for each packet in the stream
- Total packets - expected number of packets in the stream
- Timestamp (nanoseconds) - when the packet was created
- Payload - configurable size data
- CRC32 checksum - validates packet integrity
- Magic boundary markers - detect truncation and concatenation

## Usage

### Server Mode

Start a server to receive and analyze packets:

```bash
cargo run -- server --port 8080
```

The server will:
- Listen for incoming HTTP POST requests
- Parse binary packets from request bodies
- Validate CRC checksums and boundary markers
- Track received packets per stream
- Display real-time packet reception
- Detect missing, duplicate, or corrupted packets

### Client Mode

Send packets to test network reliability:

```bash
cargo run -- client \
  --url http://your-server:8080 \
  --threads 4 \
  --requests-per-thread 100 \
  --packets-per-request 10 \
  --packet-payload-size 1024
```

#### Client Options

- `--url` - Target server URL
- `--threads` - Number of parallel sending threads (default: 4)
- `--requests-per-thread` - HTTP requests each thread sends (default: 100)
- `--packets-per-request` - Packets bundled per request (default: 10)
- `--packet-payload-size` - Payload size in bytes (default: 1024)
- `--max-request-size` - Optional limit on HTTP request body size
- `--delay-ms` - Optional delay between requests in milliseconds
- `--target-ip` - Override DNS resolution to connect to a specific IP address (useful for testing specific Cloudflare edge servers)

#### Simulation Flags (Testing)

For testing server detection capabilities:

- `--simulate-drop-percent <0-100>` - Randomly skip sending packets
- `--simulate-corrupt-percent <0-100>` - Corrupt packet CRC checksums
- `--simulate-duplicate-percent <0-100>` - Send duplicate packets
- `--simulate-truncate-percent <0-100>` - Truncate packets mid-stream

Example:
```bash
cargo run -- client \
  --url http://localhost:8080 \
  --threads 1 \
  --requests-per-thread 10 \
  --packets-per-request 20 \
  --simulate-drop-percent 10 \
  --simulate-corrupt-percent 5
```

This allows you to verify the server correctly detects packet loss, corruption, duplicates, and truncation.

## Example Testing Scenario

**Terminal 1 - Start server:**
```bash
cargo run -- server --port 8080
```

**Terminal 2 - Run client test:**
```bash
cargo run -- client \
  --url http://localhost:8080 \
  --threads 2 \
  --requests-per-thread 50 \
  --packets-per-request 20 \
  --packet-payload-size 2048
```

This sends 2,000 total packets (2 threads × 50 requests × 20 packets).

## Troubleshooting Cloudflare

To test Cloudflare packet delivery:

1. Deploy the server behind Cloudflare
2. Run the client from different geographic locations
3. Monitor for:
   - Packet loss (missing sequence IDs)
   - Corruption (CRC failures)
   - Duplicates
   - Out-of-order delivery
   - Latency variations

The server output will show exactly which packets were received, making it easy to identify patterns in packet loss across different Cloudflare data centers.

### Testing Specific Cloudflare Edge Servers

To test a specific Cloudflare edge server IP:

```bash
# First, find Cloudflare IPs for your domain
dig your-domain.com

# Test a specific IP while keeping the domain in the Host header
cargo run -- client \
  --url https://your-domain.com/endpoint \
  --target-ip 104.16.123.45 \
  --threads 4 \
  --requests-per-thread 100
```

This connects directly to the specified IP address while maintaining the correct Host header, allowing you to isolate issues to specific data centers.

## Building

```bash
cargo build --release
```

The release binary will be in `target/release/cloudflare-troubleshooting`.

## Dependencies

- tokio - async runtime
- hyper - HTTP server
- reqwest - HTTP client (with rustls)
- clap - CLI parsing
- uuid - stream IDs
- crc32fast - checksum validation
