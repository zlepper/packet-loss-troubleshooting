use std::time::{Duration, Instant};
use std::net::IpAddr;
use uuid::Uuid;

use crate::analysis::ClientAnalyzer;
use crate::models::RequestStats;
use crate::packet::{Packet, HEADER_SIZE, FOOTER_SIZE};

// Constants for pseudo-random number generation
const HASH_PRIME_1: u64 = 2654435761;
const HASH_PRIME_2: u64 = 1597334677;
const HASH_PRIME_3: u64 = 3141592653;
const HASH_PRIME_4: u64 = 2718281828;

/// Generate a pseudo-random value (0-99) based on sequence and thread ID
/// Uses different hash primes for different random streams to avoid correlation
fn pseudo_random(sequence: u64, thread_id: usize, variant: u8) -> f64 {
    let (prime1, prime2) = match variant {
        0 => (HASH_PRIME_1, HASH_PRIME_2),
        1 => (HASH_PRIME_2, HASH_PRIME_1),
        2 => (HASH_PRIME_3, HASH_PRIME_4),
        3 => (HASH_PRIME_4, HASH_PRIME_3),
        _ => (HASH_PRIME_1, HASH_PRIME_2),
    };

    let hash = ((sequence.wrapping_mul(prime1) ^ (thread_id as u64).wrapping_mul(prime2)) >> 32) % 100;
    hash as f64
}

/// Build an HTTP client with optional DNS resolution override
fn build_http_client(config: &ClientConfig) -> Result<reqwest::Client, Box<dyn std::error::Error + Send + Sync>> {
    let timeout = Duration::from_secs(config.timeout_secs.unwrap_or(30));
    let mut client_builder = reqwest::Client::builder().timeout(timeout);

    // Accept invalid HTTPS certificates if configured
    if config.accept_invalid_certs {
        client_builder = client_builder.danger_accept_invalid_certs(true);
    }

    if let Some(ref target_ip) = config.target_ip {
        // Parse the URL to get domain and port
        let url = reqwest::Url::parse(&config.url)?;
        let domain = url.host_str().ok_or("Invalid URL: no host")?;
        let port = url.port_or_known_default().ok_or("Invalid URL: no port")?;

        // Parse the target IP and create SocketAddr
        let addr: std::net::SocketAddr = format!("{}:{}", target_ip, port).parse()?;
        client_builder = client_builder.resolve(domain, addr);
    }

    Ok(client_builder.build()?)
}

/// Create a packet with simulations applied, returns encoded bytes and whether to skip
fn create_packet_with_simulation(
    stream_id: Uuid,
    current_sequence: u64,
    total_packets: u64,
    payload_size: usize,
    thread_id: usize,
    config: &ClientConfig,
) -> Option<Vec<u8>> {
    let packet = Packet::new(stream_id, current_sequence, total_packets, payload_size);
    let mut encoded = packet.encode();

    // Simulate packet drop
    if let Some(drop_pct) = config.simulate_drop_percent {
        if pseudo_random(current_sequence, thread_id, 0) < drop_pct {
            println!("  [SIMULATION] Thread {} dropping packet seq={}", thread_id, current_sequence);
            return None; // Drop this packet
        }
    }

    // Simulate packet corruption (corrupt the CRC)
    if let Some(corrupt_pct) = config.simulate_corrupt_percent {
        if pseudo_random(current_sequence, thread_id, 1) < corrupt_pct {
            println!("  [SIMULATION] Thread {} corrupting packet seq={}", thread_id, current_sequence);
            let crc_offset = encoded.len() - 8; // CRC is 8 bytes from end (4 CRC + 4 end magic)
            encoded[crc_offset] ^= 0xFF; // Flip bits in CRC
        }
    }

    // Simulate packet truncation
    if let Some(truncate_pct) = config.simulate_truncate_percent {
        if pseudo_random(current_sequence, thread_id, 2) < truncate_pct {
            let truncate_at = encoded.len() / 2;
            println!("  [SIMULATION] Thread {} truncating packet seq={} at byte {}",
                thread_id, current_sequence, truncate_at);
            encoded.truncate(truncate_at);
        }
    }

    Some(encoded)
}

/// Fetch Cloudflare's /cdn-cgi/trace endpoint to get datacenter information
async fn fetch_cloudflare_trace(config: &ClientConfig) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let client = build_http_client(config)?;

    // Parse the target URL to get the base URL
    let url = reqwest::Url::parse(&config.url)?;
    let trace_url = format!("{}://{}/cdn-cgi/trace", url.scheme(), url.host_str().ok_or("Invalid URL: no host")?);

    let response = client.get(&trace_url).send().await?;

    if !response.status().is_success() {
        return Err(format!("Failed to fetch /cdn-cgi/trace: HTTP {}", response.status()).into());
    }

    let body = response.text().await?;
    Ok(body)
}

/// Parse the local-ip-ranges.csv file and extract IPs for a given region
fn get_cloudflare_ips_for_region(region: &str) -> Result<Vec<IpAddr>, Box<dyn std::error::Error + Send + Sync>> {
    let csv_path = "local-ip-ranges.csv";
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_path(csv_path)?;

    let mut ips = Vec::new();
    let region_lower = region.to_lowercase();

    for result in reader.records() {
        let record = result?;
        if record.len() < 4 {
            continue;
        }

        let cidr = &record[0];
        let country = &record[1];
        let region_code = &record[2];
        let city = &record[3];

        // Match against region code, city name, or country code (case-insensitive)
        let matches = region_code.to_lowercase().contains(&region_lower)
            || city.to_lowercase().contains(&region_lower)
            || country.to_lowercase().contains(&region_lower);

        if matches {
            // Parse CIDR and get the network address (first IP in the range)
            if let Ok(network) = cidr.parse::<ipnet::IpNet>() {
                let ip = network.network();
                // Only include IPv4 addresses
                if ip.is_ipv4() {
                    ips.push(ip);
                }
            }
        }
    }

    if ips.is_empty() {
        return Err(format!("No Cloudflare IPv4 addresses found for region: {}", region).into());
    }

    Ok(ips)
}

#[derive(Clone)]
pub struct ClientConfig {
    pub url: String,
    pub threads: usize,
    pub requests_per_thread: usize,
    pub packets_per_request: Option<usize>,
    pub target_request_size: Option<usize>,
    pub packet_payload_size: usize,
    pub max_request_size: Option<usize>,
    pub delay_ms: Option<u64>,
    pub timeout_secs: Option<u64>,
    pub simulate_drop_percent: Option<f64>,
    pub simulate_corrupt_percent: Option<f64>,
    pub simulate_duplicate_percent: Option<f64>,
    pub simulate_truncate_percent: Option<f64>,
    pub target_ip: Option<String>,
    pub cloudflare_region: Option<String>,
    pub print_colo: bool,
    pub accept_invalid_certs: bool,
}

pub struct Client {
    config: ClientConfig,
    stream_id: Uuid,
    analyzer: ClientAnalyzer,
}

impl Client {
    pub fn new(mut config: ClientConfig) -> Self {
        let stream_id = Uuid::new_v4();
        let analyzer = ClientAnalyzer::new(config.threads);

        // Calculate packets_per_request from target_request_size if provided
        let packets_per_request = if let Some(target_size) = config.target_request_size {
            let packet_size = HEADER_SIZE + config.packet_payload_size + FOOTER_SIZE;
            let calculated = target_size.div_ceil(packet_size); // Round up
            let calculated = calculated.max(1); // At least 1 packet
            println!("Client configuration:");
            println!("  Stream ID: {}", stream_id);
            println!("  Target URL: {}", config.url);
            println!("  Print datacenter info: {}", config.print_colo);
            println!("  Threads: {}", config.threads);
            println!("  Requests per thread: {}", config.requests_per_thread);
            println!("  Target request size: {} bytes ({:.2} MB)", target_size, target_size as f64 / 1_048_576.0);
            println!("  Packet payload size: {} bytes", config.packet_payload_size);
            println!("  Calculated packets per request: {} (actual size: {} bytes, {:.2} MB)",
                calculated,
                calculated * packet_size,
                (calculated * packet_size) as f64 / 1_048_576.0
            );
            calculated
        } else {
            let packets = config.packets_per_request.unwrap_or(10); // Default to 10 if not specified
            println!("Client configuration:");
            println!("  Stream ID: {}", stream_id);
            println!("  Target URL: {}", config.url);
            println!("  Print datacenter info: {}", config.print_colo);
            println!("  Threads: {}", config.threads);
            println!("  Requests per thread: {}", config.requests_per_thread);
            println!("  Packets per request: {}", packets);
            println!("  Packet payload size: {} bytes", config.packet_payload_size);
            packets
        };
        if let Some(max_size) = config.max_request_size {
            println!("  Max request size: {} bytes", max_size);
        }
        if let Some(delay) = config.delay_ms {
            println!("  Delay between requests: {}ms", delay);
        }
        if let Some(timeout) = config.timeout_secs {
            println!("  Request timeout: {}s", timeout);
        }
        if let Some(ref region) = config.cloudflare_region {
            println!("  Loading Cloudflare IPs for region '{}'...", region);
            match get_cloudflare_ips_for_region(region) {
                Ok(ips) => {
                    println!("  Cloudflare region: {} ({} IPv4 addresses found)", region, ips.len());
                    if ips.len() <= 10 {
                        for ip in &ips {
                            println!("    - {}", ip);
                        }
                    } else {
                        println!("    First 10 IPs:");
                        for ip in ips.iter().take(10) {
                            println!("    - {}", ip);
                        }
                        println!("    ... and {} more", ips.len() - 10);
                    }

                    // Select one IP using timestamp-based pseudo-random selection
                    use std::time::{SystemTime, UNIX_EPOCH};
                    let timestamp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_nanos();
                    let selected_index = (timestamp as usize) % ips.len();
                    let selected_ip = ips[selected_index];

                    println!("  ✓ Selected IP: {} (index {}/{})", selected_ip, selected_index + 1, ips.len());
                    config.target_ip = Some(selected_ip.to_string());
                }
                Err(e) => {
                    eprintln!("Error loading Cloudflare IPs for region '{}': {}", region, e);
                    eprintln!("Continuing without region-specific targeting.");
                }
            }
        }
        if let Some(ref ip) = config.target_ip {
            println!("  Target IP override: {}", ip);
        }

        // Print simulation settings if any are enabled
        if config.simulate_drop_percent.is_some()
            || config.simulate_corrupt_percent.is_some()
            || config.simulate_duplicate_percent.is_some()
            || config.simulate_truncate_percent.is_some()
        {
            println!("\n  ⚠️  SIMULATION MODE ENABLED:");
            if let Some(pct) = config.simulate_drop_percent {
                println!("    - Drop packets: {}%", pct);
            }
            if let Some(pct) = config.simulate_corrupt_percent {
                println!("    - Corrupt packets (bad CRC): {}%", pct);
            }
            if let Some(pct) = config.simulate_duplicate_percent {
                println!("    - Duplicate packets: {}%", pct);
            }
            if let Some(pct) = config.simulate_truncate_percent {
                println!("    - Truncate packets: {}%", pct);
            }
        }

        let total_packets = config.threads * config.requests_per_thread * packets_per_request;
        println!("  Total packets to send: {}", total_packets);
        println!();

        // Store the calculated packets_per_request back in config
        config.packets_per_request = Some(packets_per_request);

        Self {
            config,
            stream_id,
            analyzer,
        }
    }

    pub async fn run(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Print Cloudflare datacenter info if requested
        if self.config.print_colo {
            println!("\n========================================");
            println!("Cloudflare CDN-CGI Trace");
            println!("========================================\n");

            match fetch_cloudflare_trace(&self.config).await {
                Ok(trace_output) => {
                    println!("{}", trace_output);
                }
                Err(e) => {
                    eprintln!("Failed to fetch /cdn-cgi/trace: {}", e);
                    eprintln!("This may not be a Cloudflare-served endpoint.\n");
                }
            }

            println!("========================================\n");
        }

        let packets_per_request = self.config.packets_per_request.expect("packets_per_request should be set by Client::new");
        let total_packets = self.config.threads
            * self.config.requests_per_thread
            * packets_per_request;

        println!("Starting client with {} threads...\n", self.config.threads);

        let mut handles = Vec::new();

        for thread_id in 0..self.config.threads {
            let config = self.config.clone();
            let stream_id = self.stream_id;
            let analyzer = self.analyzer.clone();

            let handle = tokio::spawn(async move {
                run_client_thread(
                    thread_id,
                    config,
                    stream_id,
                    total_packets as u64,
                    analyzer,
                )
                .await
            });

            handles.push(handle);
        }

        // Wait for all threads to complete
        for handle in handles {
            handle.await??;
        }

        println!("\nAll threads completed!");
        self.analyzer.print_summary();

        Ok(())
    }
}

async fn run_client_thread(
    thread_id: usize,
    config: ClientConfig,
    stream_id: Uuid,
    total_packets: u64,
    analyzer: ClientAnalyzer,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Calculate sequence ID range for this thread
    let packets_per_request = config.packets_per_request.expect("packets_per_request should be set by Client::new");
    let packets_per_thread = config.requests_per_thread * packets_per_request;
    let start_sequence = thread_id * packets_per_thread;

    println!("Thread {} starting (sequences {} to {})",
        thread_id,
        start_sequence,
        start_sequence + packets_per_thread - 1
    );

    let client = build_http_client(&config)?;

    let mut current_sequence = start_sequence as u64;

    for request_num in 0..config.requests_per_thread {
        let start_time = Instant::now();

        // Calculate expected body size WITHOUT simulations (for Content-Length header)
        let full_packet_size = HEADER_SIZE + config.packet_payload_size + FOOTER_SIZE;
        let expected_body_size = packets_per_request * full_packet_size;

        // Build request body with multiple packets
        let mut request_body = Vec::new();
        let mut packets_in_request = 0;

        for _ in 0..packets_per_request {
            let encoded = create_packet_with_simulation(
                stream_id,
                current_sequence,
                total_packets,
                config.packet_payload_size,
                thread_id,
                &config,
            );

            current_sequence += 1;

            // Skip if packet was dropped
            let Some(encoded) = encoded else {
                continue;
            };

            // Check if adding this packet would exceed max request size
            if let Some(max_size) = config.max_request_size {
                if request_body.len() + encoded.len() > max_size {
                    break;
                }
            }

            request_body.extend(&encoded);
            packets_in_request += 1;

            // Simulate packet duplication
            if let Some(dup_pct) = config.simulate_duplicate_percent {
                if pseudo_random(current_sequence - 1, thread_id, 3) < dup_pct {
                    println!("  [SIMULATION] Thread {} duplicating packet seq={}", thread_id, current_sequence - 1);
                    request_body.extend(&encoded);
                }
            }
        }

        // Send request with Content-Length set to expected size (pre-simulation)
        // This creates an intentionally invalid request when simulations drop packets
        let result = client
            .post(&config.url)
            .header("Content-Type", "application/octet-stream")
            .header("Content-Length", expected_body_size.to_string())
            .body(request_body.clone())
            .send()
            .await;

        let duration = start_time.elapsed();
        let duration_ms = duration.as_secs_f64() * 1000.0;

        match result {
            Ok(response) => {
                let status = response.status();

                // Try to parse response body
                let body_result = response.text().await;

                match body_result {
                    Ok(body) => {
                        // Parse server stats from JSON
                        let stats: Result<RequestStats, _> = serde_json::from_str(&body);

                        let (server_received, server_expected, server_missing, server_corrupted) = match stats {
                            Ok(ref s) => (s.packets_received, s.packets_expected, s.packets_missing, s.packets_corrupted),
                            Err(_) => {
                                eprintln!(
                                    "Thread {} request {}: Failed to parse server response",
                                    thread_id, request_num
                                );
                                (0, 0, 0, 0)
                            }
                        };

                        if status.is_success() {
                            analyzer.record_request(
                                thread_id,
                                true,
                                duration_ms,
                                packets_in_request,
                                request_body.len(),
                            );

                            if (request_num + 1) % 10 == 0 || request_num == 0 {
                                println!(
                                    "Thread {} progress: {}/{} requests ({} packets, {:.2}ms)",
                                    thread_id,
                                    request_num + 1,
                                    config.requests_per_thread,
                                    packets_in_request,
                                    duration_ms
                                );
                            }
                        } else if status == reqwest::StatusCode::BAD_REQUEST {
                            // Server detected issues
                            analyzer.record_request(thread_id, false, duration_ms, 0, 0);

                            let mut issues = Vec::new();
                            if server_missing > 0 {
                                issues.push(format!("{} missing", server_missing));
                            }
                            if server_corrupted > 0 {
                                issues.push(format!("{} corrupted", server_corrupted));
                            }

                            // Check for byte mismatch from stats
                            if let Ok(ref s) = stats {
                                if let Some(expected) = s.bytes_expected {
                                    if expected != s.bytes_received {
                                        issues.push(format!(
                                            "byte mismatch: expected {} bytes, received {}",
                                            expected, s.bytes_received
                                        ));
                                    }
                                }
                            }

                            eprintln!(
                                "Thread {} request {}: Server detected issues! Sent {} packets, server received {}/{}{}",
                                thread_id, request_num, packets_in_request, server_received, server_expected,
                                if issues.is_empty() { String::new() } else { format!(" ({})", issues.join(", ")) }
                            );
                        } else {
                            analyzer.record_request(thread_id, false, duration_ms, 0, 0);
                            eprintln!(
                                "Thread {} request {} failed with status: {}",
                                thread_id, request_num, status
                            );
                        }
                    }
                    Err(e) => {
                        analyzer.record_request(thread_id, false, duration_ms, 0, 0);
                        eprintln!(
                            "Thread {} request {}: Failed to read response body: {}",
                            thread_id, request_num, e
                        );
                    }
                }
            }
            Err(e) => {
                analyzer.record_request(thread_id, false, duration_ms, 0, 0);
                eprintln!(
                    "Thread {} request {} failed with error: {:?}",
                    thread_id, request_num, e
                );
            }
        }

        // Delay between requests if configured
        if let Some(delay) = config.delay_ms {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
    }

    println!("Thread {} completed", thread_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pseudo_random_deterministic() {
        // Same inputs should produce same outputs
        let val1 = pseudo_random(42, 0, 0);
        let val2 = pseudo_random(42, 0, 0);
        assert_eq!(val1, val2);
    }

    #[test]
    fn test_pseudo_random_range() {
        // Values should be in range 0-99
        for seq in 0..100 {
            for thread_id in 0..10 {
                for variant in 0..4 {
                    let val = pseudo_random(seq, thread_id, variant);
                    assert!(val >= 0.0 && val < 100.0, "Value {} out of range", val);
                }
            }
        }
    }

    #[test]
    fn test_pseudo_random_different_variants() {
        // Different variants should produce different values (usually)
        let val0 = pseudo_random(42, 0, 0);
        let val1 = pseudo_random(42, 0, 1);
        let val2 = pseudo_random(42, 0, 2);
        let val3 = pseudo_random(42, 0, 3);

        // At least some should be different
        let all_same = val0 == val1 && val1 == val2 && val2 == val3;
        assert!(!all_same, "All variants produced the same value");
    }

    #[test]
    fn test_create_packet_with_simulation_no_simulation() {
        let stream_id = Uuid::new_v4();
        let config = ClientConfig {
            url: "http://localhost:8080".to_string(),
            threads: 1,
            requests_per_thread: 1,
            packets_per_request: Some(1),
            target_request_size: None,
            packet_payload_size: 64,
            max_request_size: None,
            delay_ms: None,
            timeout_secs: None,
            simulate_drop_percent: None,
            simulate_corrupt_percent: None,
            simulate_duplicate_percent: None,
            simulate_truncate_percent: None,
            target_ip: None,
            cloudflare_region: None,
            print_colo: false,
            accept_invalid_certs: false,
        };

        let result = create_packet_with_simulation(stream_id, 0, 100, 64, 0, &config);
        assert!(result.is_some());

        let encoded = result.unwrap();
        assert!(encoded.len() > 64); // Should have header + payload + footer
    }

    #[test]
    fn test_create_packet_with_simulation_always_drop() {
        let stream_id = Uuid::new_v4();
        let config = ClientConfig {
            url: "http://localhost:8080".to_string(),
            threads: 1,
            requests_per_thread: 1,
            packets_per_request: Some(1),
            target_request_size: None,
            packet_payload_size: 64,
            max_request_size: None,
            delay_ms: None,
            timeout_secs: None,
            simulate_drop_percent: Some(100.0), // Always drop
            simulate_corrupt_percent: None,
            simulate_duplicate_percent: None,
            simulate_truncate_percent: None,
            target_ip: None,
            cloudflare_region: None,
            print_colo: false,
            accept_invalid_certs: false,
        };

        // Try several sequences - should all be dropped
        for seq in 0..10 {
            let result = create_packet_with_simulation(stream_id, seq, 100, 64, 0, &config);
            assert!(result.is_none(), "Packet {} was not dropped", seq);
        }
    }

    #[test]
    fn test_create_packet_with_simulation_corruption() {
        let stream_id = Uuid::new_v4();
        let config = ClientConfig {
            url: "http://localhost:8080".to_string(),
            threads: 1,
            requests_per_thread: 1,
            packets_per_request: Some(1),
            target_request_size: None,
            packet_payload_size: 64,
            max_request_size: None,
            delay_ms: None,
            timeout_secs: None,
            simulate_drop_percent: None,
            simulate_corrupt_percent: Some(100.0), // Always corrupt
            simulate_duplicate_percent: None,
            simulate_truncate_percent: None,
            target_ip: None,
            cloudflare_region: None,
            print_colo: false,
            accept_invalid_certs: false,
        };

        // Create a non-corrupted packet for comparison
        let config_clean = ClientConfig {
            simulate_corrupt_percent: None,
            ..config.clone()
        };

        for seq in 0..5 {
            let corrupted = create_packet_with_simulation(stream_id, seq, 100, 64, 0, &config).unwrap();
            let clean = create_packet_with_simulation(stream_id, seq, 100, 64, 0, &config_clean).unwrap();

            // Corrupted packet should differ from clean packet (CRC was modified)
            assert_ne!(corrupted, clean, "Corrupted packet seq={} matches clean packet", seq);
        }
    }

    #[test]
    fn test_create_packet_with_simulation_truncation() {
        let stream_id = Uuid::new_v4();
        let config = ClientConfig {
            url: "http://localhost:8080".to_string(),
            threads: 1,
            requests_per_thread: 1,
            packets_per_request: Some(1),
            target_request_size: None,
            packet_payload_size: 256,
            max_request_size: None,
            delay_ms: None,
            timeout_secs: None,
            simulate_drop_percent: None,
            simulate_corrupt_percent: None,
            simulate_duplicate_percent: None,
            simulate_truncate_percent: Some(100.0), // Always truncate
            target_ip: None,
            cloudflare_region: None,
            print_colo: false,
            accept_invalid_certs: false,
        };

        let config_clean = ClientConfig {
            simulate_truncate_percent: None,
            ..config.clone()
        };

        for seq in 0..5 {
            let truncated = create_packet_with_simulation(stream_id, seq, 100, 256, 0, &config).unwrap();
            let clean = create_packet_with_simulation(stream_id, seq, 100, 256, 0, &config_clean).unwrap();

            // Truncated packet should be smaller
            assert!(truncated.len() < clean.len(),
                "Truncated packet seq={} is not smaller (truncated={}, clean={})",
                seq, truncated.len(), clean.len());
        }
    }
}
