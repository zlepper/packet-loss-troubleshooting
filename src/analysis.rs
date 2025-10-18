use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

use crate::packet::Packet;

#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub sequence_id: u64,
    pub timestamp_nanos: u64,
    pub received_at: Instant,
}

#[derive(Debug)]
pub struct StreamStats {
    pub stream_id: Uuid,
    pub total_expected: u64,
    pub packets: HashMap<u64, PacketInfo>,
    pub duplicates: Vec<u64>,
    pub corrupted_count: usize,
    pub first_received: Option<Instant>,
    pub last_received: Option<Instant>,
}

impl StreamStats {
    pub fn new(stream_id: Uuid, total_expected: u64) -> Self {
        Self {
            stream_id,
            total_expected,
            packets: HashMap::new(),
            duplicates: Vec::new(),
            corrupted_count: 0,
            first_received: None,
            last_received: None,
        }
    }

    pub fn add_packet(&mut self, packet: &Packet) {
        let now = Instant::now();

        if self.first_received.is_none() {
            self.first_received = Some(now);
        }
        self.last_received = Some(now);

        if self.packets.contains_key(&packet.sequence_id) {
            self.duplicates.push(packet.sequence_id);
        } else {
            self.packets.insert(
                packet.sequence_id,
                PacketInfo {
                    sequence_id: packet.sequence_id,
                    timestamp_nanos: packet.timestamp_nanos,
                    received_at: now,
                },
            );
        }
    }

    pub fn record_corruption(&mut self) {
        self.corrupted_count += 1;
    }

    pub fn missing_sequences(&self) -> Vec<u64> {
        let mut missing = Vec::new();
        for seq in 0..self.total_expected {
            if !self.packets.contains_key(&seq) {
                missing.push(seq);
            }
        }
        missing
    }

    pub fn received_count(&self) -> usize {
        self.packets.len()
    }

    pub fn is_complete(&self) -> bool {
        self.received_count() == self.total_expected as usize
    }

    pub fn loss_percentage(&self) -> f64 {
        if self.total_expected == 0 {
            return 0.0;
        }
        let missing = self.total_expected as usize - self.received_count();
        (missing as f64 / self.total_expected as f64) * 100.0
    }

    pub fn print_summary(&self) {
        println!("\n=== Stream {} Summary ===", self.stream_id);
        println!("Expected packets: {}", self.total_expected);
        println!("Received packets: {}", self.received_count());
        println!("Missing packets: {}", self.total_expected as usize - self.received_count());
        println!("Loss percentage: {:.2}%", self.loss_percentage());
        println!("Duplicate packets: {}", self.duplicates.len());
        println!("Corrupted packets: {}", self.corrupted_count);

        if let (Some(first), Some(last)) = (self.first_received, self.last_received) {
            let duration = last.duration_since(first);
            println!("Duration: {:.3}s", duration.as_secs_f64());
        }

        let missing = self.missing_sequences();
        if !missing.is_empty() && missing.len() <= 20 {
            println!("\nMissing sequence IDs: {:?}", missing);
        } else if !missing.is_empty() {
            println!("\nMissing sequence IDs (first 20): {:?}...", &missing[..20]);
        }

        if !self.duplicates.is_empty() && self.duplicates.len() <= 20 {
            println/home/rasmus/projects/mnp!("Duplicate sequence IDs: {:?}", self.duplicates);
        } else if !self.duplicates.is_empty() {
            println!("Duplicate sequence IDs (first 20): {:?}...", &self.duplicates[..20]);
        }

        // Calculate latency statistics if we have packets
        if !self.packets.is_empty() {
            self.print_latency_stats();
        }
    }

    fn print_latency_stats(&self) {
        let mut latencies: Vec<f64> = self
            .packets
            .values()
            .filter_map(|info| {
                let sent_nanos = info.timestamp_nanos;
                let received_nanos = info.received_at.elapsed().as_nanos() as u64;
                let now_nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos() as u64;

                // Calculate latency: when we received it relative to when it was sent
                if now_nanos > sent_nanos {
                    let latency_nanos = now_nanos - sent_nanos - received_nanos;
                    Some(latency_nanos as f64 / 1_000_000.0) // Convert to milliseconds
                } else {
                    None
                }
            })
            .collect();

        if latencies.is_empty() {
            return;
        }

        latencies.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let min = latencies.first().unwrap();
        let max = latencies.last().unwrap();
        let avg = latencies.iter().sum::<f64>() / latencies.len() as f64;
        let median = latencies[latencies.len() / 2];
        let p95 = latencies[(latencies.len() as f64 * 0.95) as usize];
        let p99 = latencies[(latencies.len() as f64 * 0.99) as usize];

        println!("\nLatency statistics (ms):");
        println!("  Min: {:.2}", min);
        println!("  Max: {:.2}", max);
        println!("  Avg: {:.2}", avg);
        println!("  Median: {:.2}", median);
        println!("  P95: {:.2}", p95);
        println!("  P99: {:.2}", p99);
    }
}

#[derive(Clone)]
pub struct ServerAnalyzer {
    streams: Arc<Mutex<HashMap<Uuid, StreamStats>>>,
}

impl ServerAnalyzer {
    pub fn new() -> Self {
        Self {
            streams: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn add_packet(&self, packet: &Packet) {
        let mut streams = self.streams.lock().unwrap();
        let stats = streams
            .entry(packet.stream_id)
            .or_insert_with(|| StreamStats::new(packet.stream_id, packet.total_packets));
        stats.add_packet(packet);
    }

    pub fn record_corruption(&self, stream_id: Uuid, total_packets: u64) {
        let mut streams = self.streams.lock().unwrap();
        let stats = streams
            .entry(stream_id)
            .or_insert_with(|| StreamStats::new(stream_id, total_packets));
        stats.record_corruption();
    }

    pub fn print_all_summaries(&self) {
        let streams = self.streams.lock().unwrap();
        for stats in streams.values() {
            stats.print_summary();
        }
    }

    pub fn get_stream_ids(&self) -> Vec<Uuid> {
        let streams = self.streams.lock().unwrap();
        streams.keys().copied().collect()
    }
}

#[derive(Debug, Clone)]
pub struct ClientThreadStats {
    pub thread_id: usize,
    pub requests_sent: usize,
    pub requests_failed: usize,
    pub packets_sent: usize,
    pub total_bytes_sent: usize,
    pub request_durations_ms: Vec<f64>,
}

impl ClientThreadStats {
    pub fn new(thread_id: usize) -> Self {
        Self {
            thread_id,
            requests_sent: 0,
            requests_failed: 0,
            packets_sent: 0,
            total_bytes_sent: 0,
            request_durations_ms: Vec::new(),
        }
    }

    pub fn record_request(&mut self, success: bool, duration_ms: f64, packets: usize, bytes: usize) {
        if success {
            self.requests_sent += 1;
            self.packets_sent += packets;
            self.total_bytes_sent += bytes;
            self.request_durations_ms.push(duration_ms);
        } else {
            self.requests_failed += 1;
        }
    }
}

#[derive(Clone)]
pub struct ClientAnalyzer {
    stats: Arc<Mutex<Vec<ClientThreadStats>>>,
    start_time: Instant,
}

impl ClientAnalyzer {
    pub fn new(num_threads: usize) -> Self {
        let stats: Vec<ClientThreadStats> = (0..num_threads)
            .map(|i| ClientThreadStats::new(i))
            .collect();

        Self {
            stats: Arc::new(Mutex::new(stats)),
            start_time: Instant::now(),
        }
    }

    pub fn record_request(
        &self,
        thread_id: usize,
        success: bool,
        duration_ms: f64,
        packets: usize,
        bytes: usize,
    ) {
        let mut stats = self.stats.lock().unwrap();
        if let Some(thread_stats) = stats.get_mut(thread_id) {
            thread_stats.record_request(success, duration_ms, packets, bytes);
        }
    }

    pub fn print_summary(&self) {
        let stats = self.stats.lock().unwrap();
        let total_duration = self.start_time.elapsed();

        println!("\n=== Client Summary ===");
        println!("Total duration: {:.3}s", total_duration.as_secs_f64());

        let total_requests: usize = stats.iter().map(|s| s.requests_sent).sum();
        let total_failed: usize = stats.iter().map(|s| s.requests_failed).sum();
        let total_packets: usize = stats.iter().map(|s| s.packets_sent).sum();
        let total_bytes: usize = stats.iter().map(|s| s.total_bytes_sent).sum();

        println!("Total requests sent: {}", total_requests);
        println!("Total requests failed: {}", total_failed);
        println!("Total packets sent: {}", total_packets);
        println!("Total bytes sent: {} ({:.2} MB)", total_bytes, total_bytes as f64 / 1_000_000.0);

        if total_duration.as_secs_f64() > 0.0 {
            let requests_per_sec = total_requests as f64 / total_duration.as_secs_f64();
            let packets_per_sec = total_packets as f64 / total_duration.as_secs_f64();
            let mbps = (total_bytes as f64 * 8.0 / 1_000_000.0) / total_duration.as_secs_f64();

            println!("Requests/sec: {:.2}", requests_per_sec);
            println!("Packets/sec: {:.2}", packets_per_sec);
            println!("Throughput: {:.2} Mbps", mbps);
        }

        // Aggregate all request durations
        let mut all_durations: Vec<f64> = stats
            .iter()
            .flat_map(|s| s.request_durations_ms.iter().copied())
            .collect();

        if !all_durations.is_empty() {
            all_durations.sort_by(|a, b| a.partial_cmp(b).unwrap());

            let min = all_durations.first().unwrap();
            let max = all_durations.last().unwrap();
            let avg = all_durations.iter().sum::<f64>() / all_durations.len() as f64;
            let median = all_durations[all_durations.len() / 2];
            let p95 = all_durations[(all_durations.len() as f64 * 0.95) as usize];
            let p99 = all_durations[(all_durations.len() as f64 * 0.99) as usize];

            println!("\nRequest duration statistics (ms):");
            println!("  Min: {:.2}", min);
            println!("  Max: {:.2}", max);
            println!("  Avg: {:.2}", avg);
            println!("  Median: {:.2}", median);
            println!("  P95: {:.2}", p95);
            println!("  P99: {:.2}", p99);
        }

        println!("\nPer-thread statistics:");
        for thread_stats in stats.iter() {
            println!("  Thread {}: {} requests, {} failed, {} packets",
                thread_stats.thread_id,
                thread_stats.requests_sent,
                thread_stats.requests_failed,
                thread_stats.packets_sent
            );
        }
    }
}
