use std::time::{Duration, Instant};
use std::net::IpAddr;
use uuid::Uuid;
use serde::Deserialize;

use crate::analysis::ClientAnalyzer;
use crate::packet::Packet;

#[derive(Deserialize)]
struct RequestStats {
    packets_received: usize,
    packets_expected: usize,
    packets_missing: usize,
    packets_corrupted: usize,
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
                ips.push(network.network());
            }
        }
    }

    if ips.is_empty() {
        return Err(format!("No Cloudflare IPs found for region: {}", region).into());
    }

    Ok(ips)
}

pub struct ClientConfig {
    pub url: String,
    pub threads: usize,
    pub requests_per_thread: usize,
    pub packets_per_request: usize,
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
    pub cloudflare_ips: Option<Vec<IpAddr>>, // Cached IPs for the region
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

        println!("Client configuration:");
        println!("  Stream ID: {}", stream_id);
        println!("  Target URL: {}", config.url);
        println!("  Threads: {}", config.threads);
        println!("  Requests per thread: {}", config.requests_per_thread);
        println!("  Packets per request: {}", config.packets_per_request);
        println!("  Packet payload size: {} bytes", config.packet_payload_size);
        if let Some(max_size) = config.max_request_size {
            println!("  Max request size: {} bytes", max_size);
        }
        if let Some(delay) = config.delay_ms {
            println!("  Delay between requests: {}ms", delay);
        }
        if let Some(timeout) = config.timeout_secs {
            println!("  Request timeout: {}s", timeout);
        }
        if let Some(ref ip) = config.target_ip {
            println!("  Target IP override: {}", ip);
        }
        if let Some(ref region) = config.cloudflare_region {
            println!("  Loading Cloudflare IPs for region '{}'...", region);
            match get_cloudflare_ips_for_region(region) {
                Ok(ips) => {
                    println!("  Cloudflare region: {} ({} IPs found)", region, ips.len());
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
                    config.cloudflare_ips = Some(ips); // Cache the IPs
                }
                Err(e) => {
                    eprintln!("Error loading Cloudflare IPs for region '{}': {}", region, e);
                    eprintln!("Continuing without region-specific targeting.");
                }
            }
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

        let total_packets = config.threads * config.requests_per_thread * config.packets_per_request;
        println!("  Total packets to send: {}", total_packets);
        println!();

        Self {
            config,
            stream_id,
            analyzer,
        }
    }

    pub async fn run(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let total_packets = self.config.threads
            * self.config.requests_per_thread
            * self.config.packets_per_request;

        println!("Starting client with {} threads...\n", self.config.threads);

        let mut handles = Vec::new();

        for thread_id in 0..self.config.threads {
            let config = ClientConfig {
                url: self.config.url.clone(),
                threads: self.config.threads,
                requests_per_thread: self.config.requests_per_thread,
                packets_per_request: self.config.packets_per_request,
                packet_payload_size: self.config.packet_payload_size,
                max_request_size: self.config.max_request_size,
                delay_ms: self.config.delay_ms,
                timeout_secs: self.config.timeout_secs,
                simulate_drop_percent: self.config.simulate_drop_percent,
                simulate_corrupt_percent: self.config.simulate_corrupt_percent,
                simulate_duplicate_percent: self.config.simulate_duplicate_percent,
                simulate_truncate_percent: self.config.simulate_truncate_percent,
                target_ip: self.config.target_ip.clone(),
                cloudflare_region: self.config.cloudflare_region.clone(),
                cloudflare_ips: self.config.cloudflare_ips.clone(),
            };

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
    let packets_per_thread = config.requests_per_thread * config.packets_per_request;
    let start_sequence = thread_id * packets_per_thread;

    println!("Thread {} starting (sequences {} to {})",
        thread_id,
        start_sequence,
        start_sequence + packets_per_thread - 1
    );

    // Build HTTP client with optional DNS override
    let timeout = Duration::from_secs(config.timeout_secs.unwrap_or(30));
    let mut client_builder = reqwest::Client::builder()
        .timeout(timeout);

    if let Some(ref target_ip) = config.target_ip {
        // Parse the URL to get domain and port
        let url = reqwest::Url::parse(&config.url)?;
        let domain = url.host_str()
            .ok_or_else(|| "Invalid URL: no host")?;
        let port = url.port_or_known_default()
            .ok_or_else(|| "Invalid URL: no port")?;

        // Parse the target IP and create SocketAddr
        let addr: std::net::SocketAddr = format!("{}:{}", target_ip, port).parse()?;

        client_builder = client_builder.resolve(domain, addr);
    } else if let Some(ref ips) = config.cloudflare_ips {
        // Use cached Cloudflare IPs from the region
        let url = reqwest::Url::parse(&config.url)?;
        let domain = url.host_str()
            .ok_or_else(|| "Invalid URL: no host")?;
        let port = url.port_or_known_default()
            .ok_or_else(|| "Invalid URL: no port")?;

        // Convert IPs to SocketAddrs
        let addrs: Vec<std::net::SocketAddr> = ips
            .iter()
            .map(|ip| std::net::SocketAddr::new(*ip, port))
            .collect();

        client_builder = client_builder.resolve_to_addrs(domain, &addrs);
    }

    let client = client_builder.build()?;

    let mut current_sequence = start_sequence as u64;

    for request_num in 0..config.requests_per_thread {
        let start_time = Instant::now();

        // Build request body with multiple packets
        let mut request_body = Vec::new();
        let mut packets_in_request = 0;

        for _ in 0..config.packets_per_request {
            let packet = Packet::new(
                stream_id,
                current_sequence,
                total_packets,
                config.packet_payload_size,
            );

            let mut encoded = packet.encode();

            // Apply simulations using pseudo-random based on sequence and thread
            // Use a simple hash to get a pseudo-random value between 0-100
            let hash = ((current_sequence.wrapping_mul(2654435761) ^ (thread_id as u64).wrapping_mul(1597334677)) >> 32) % 100;
            let random_value = hash as f64;

            // Simulate packet drop
            if let Some(drop_pct) = config.simulate_drop_percent {
                if random_value < drop_pct {
                    println!("  [SIMULATION] Thread {} dropping packet seq={}", thread_id, current_sequence);
                    current_sequence += 1;
                    continue; // Skip this packet
                }
            }

            // Use different hash for corruption check
            let hash2 = ((current_sequence.wrapping_mul(1597334677) ^ (thread_id as u64).wrapping_mul(2654435761)) >> 32) % 100;
            let random_value2 = hash2 as f64;

            // Simulate packet corruption (corrupt the CRC)
            if let Some(corrupt_pct) = config.simulate_corrupt_percent {
                if random_value2 < corrupt_pct {
                    println!("  [SIMULATION] Thread {} corrupting packet seq={}", thread_id, current_sequence);
                    let crc_offset = encoded.len() - 8; // CRC is 8 bytes from end (4 CRC + 4 end magic)
                    encoded[crc_offset] ^= 0xFF; // Flip bits in CRC
                }
            }

            // Use different hash for truncation check
            let hash3 = ((current_sequence.wrapping_mul(3141592653) ^ (thread_id as u64).wrapping_mul(2718281828)) >> 32) % 100;
            let random_value3 = hash3 as f64;

            // Simulate packet truncation
            if let Some(truncate_pct) = config.simulate_truncate_percent {
                if random_value3 < truncate_pct {
                    let truncate_at = encoded.len() / 2;
                    println!("  [SIMULATION] Thread {} truncating packet seq={} at byte {}",
                        thread_id, current_sequence, truncate_at);
                    encoded.truncate(truncate_at);
                }
            }

            // Check if adding this packet would exceed max request size
            if let Some(max_size) = config.max_request_size {
                if request_body.len() + encoded.len() > max_size {
                    break;
                }
            }

            request_body.extend(&encoded);
            packets_in_request += 1;

            // Use different hash for duplication check
            let hash4 = ((current_sequence.wrapping_mul(2718281828) ^ (thread_id as u64).wrapping_mul(3141592653)) >> 32) % 100;
            let random_value4 = hash4 as f64;

            // Simulate packet duplication
            if let Some(dup_pct) = config.simulate_duplicate_percent {
                if random_value4 < dup_pct {
                    println!("  [SIMULATION] Thread {} duplicating packet seq={}", thread_id, current_sequence);
                    request_body.extend(&encoded);
                }
            }

            current_sequence += 1;
        }

        // Send request
        let result = client
            .post(&config.url)
            .header("Content-Type", "application/octet-stream")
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
                            Ok(s) => (s.packets_received, s.packets_expected, s.packets_missing, s.packets_corrupted),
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
                    "Thread {} request {} failed with error: {}",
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
