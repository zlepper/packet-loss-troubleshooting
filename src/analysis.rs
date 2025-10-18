use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

use crate::packet::Packet;

/// Statistical metrics computed from a set of values
#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    pub count: usize,
    pub min: f64,
    pub max: f64,
    pub avg: f64,
    pub median: f64,
    pub p95: f64,
    pub p99: f64,
}

impl Stats {
    /// Compute statistics from a slice of f64 values
    /// Returns None if the input is empty or contains only NaN values
    pub fn from_values(values: &[f64]) -> Option<Self> {
        if values.is_empty() {
            return None;
        }

        // Filter out NaN and Infinity values
        let valid_values: Vec<f64> = values
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .collect();

        if valid_values.is_empty() {
            return None;
        }

        let mut sorted = valid_values.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let count = sorted.len();
        let min = sorted[0];
        let max = sorted[count - 1];
        let sum: f64 = sorted.iter().sum();
        let avg = sum / count as f64;

        // Proper median calculation: average of two middle values for even-sized arrays
        let median = if count % 2 == 0 {
            let mid = count / 2;
            (sorted[mid - 1] + sorted[mid]) / 2.0
        } else {
            sorted[count / 2]
        };

        let p95 = Self::percentile(&sorted, 0.95);
        let p99 = Self::percentile(&sorted, 0.99);

        Some(Stats {
            count,
            min,
            max,
            avg,
            median,
            p95,
            p99,
        })
    }

    /// Calculate percentile using linear interpolation
    /// Assumes sorted input
    fn percentile(sorted: &[f64], p: f64) -> f64 {
        if sorted.is_empty() {
            return 0.0;
        }
        if sorted.len() == 1 {
            return sorted[0];
        }

        let rank = p * (sorted.len() - 1) as f64;
        let lower_idx = rank.floor() as usize;
        let upper_idx = rank.ceil() as usize;

        if lower_idx == upper_idx {
            return sorted[lower_idx];
        }

        let lower_val = sorted[lower_idx];
        let upper_val = sorted[upper_idx];
        let fraction = rank - lower_idx as f64;

        lower_val + fraction * (upper_val - lower_val)
    }

    /// Print statistics in a standardized format
    pub fn print(&self, label: &str) {
        println!("\n{} (ms):", label);
        println!("  Count: {}", self.count);
        println!("  Min: {:.2}", self.min);
        println!("  Max: {:.2}", self.max);
        println!("  Avg: {:.2}", self.avg);
        println!("  Median: {:.2}", self.median);
        println!("  P95: {:.2}", self.p95);
        println!("  P99: {:.2}", self.p99);
    }
}

#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub sent_nanos: u64,
    pub received_nanos: u64,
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
        let received_nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("System time is before UNIX epoch")
            .as_nanos() as u64;

        if self.first_received.is_none() {
            self.first_received = Some(now);
        }
        self.last_received = Some(now);

        if let std::collections::hash_map::Entry::Vacant(e) = self.packets.entry(packet.sequence_id) {
            e.insert(PacketInfo {
                sent_nanos: packet.timestamp_nanos,
                received_nanos,
            });
        } else {
            self.duplicates.push(packet.sequence_id);
        }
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
            println!("Duplicate sequence IDs: {:?}", self.duplicates);
        } else if !self.duplicates.is_empty() {
            println!("Duplicate sequence IDs (first 20): {:?}...", &self.duplicates[..20]);
        }

        // Calculate latency statistics if we have packets
        if !self.packets.is_empty() {
            self.print_latency_stats();
        }
    }

    fn print_latency_stats(&self) {
        let latencies: Vec<f64> = self
            .packets
            .values()
            .filter_map(|info| {
                // Calculate latency: time from when packet was sent to when it was received
                if info.received_nanos > info.sent_nanos {
                    let latency_nanos = info.received_nanos - info.sent_nanos;
                    Some(latency_nanos as f64 / 1_000_000.0) // Convert to milliseconds
                } else {
                    None
                }
            })
            .collect();

        if let Some(stats) = Stats::from_values(&latencies) {
            stats.print("Latency statistics");
        }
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

    pub fn print_all_summaries(&self) {
        let streams = self.streams.lock().unwrap();
        for stats in streams.values() {
            stats.print_summary();
        }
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
            .map(ClientThreadStats::new)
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
        let all_durations: Vec<f64> = stats
            .iter()
            .flat_map(|s| s.request_durations_ms.iter().copied())
            .collect();

        if let Some(duration_stats) = Stats::from_values(&all_durations) {
            duration_stats.print("Request duration statistics");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stats_empty_array() {
        let values: Vec<f64> = vec![];
        let stats = Stats::from_values(&values);
        assert!(stats.is_none());
    }

    #[test]
    fn test_stats_single_value() {
        let values = vec![42.5];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 1);
        assert_eq!(stats.min, 42.5);
        assert_eq!(stats.max, 42.5);
        assert_eq!(stats.avg, 42.5);
        assert_eq!(stats.median, 42.5);
        assert_eq!(stats.p95, 42.5);
        assert_eq!(stats.p99, 42.5);
    }

    #[test]
    fn test_stats_two_values() {
        let values = vec![10.0, 20.0];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 2);
        assert_eq!(stats.min, 10.0);
        assert_eq!(stats.max, 20.0);
        assert_eq!(stats.avg, 15.0);
        assert_eq!(stats.median, 15.0); // Average of two middle values
        assert_eq!(stats.p95, 19.5); // Linear interpolation
        assert_eq!(stats.p99, 19.9); // Linear interpolation
    }

    #[test]
    fn test_stats_odd_count() {
        let values = vec![1.0, 2.0, 3.0, 4.0, 5.0];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 5);
        assert_eq!(stats.min, 1.0);
        assert_eq!(stats.max, 5.0);
        assert_eq!(stats.avg, 3.0);
        assert_eq!(stats.median, 3.0); // Middle value
    }

    #[test]
    fn test_stats_even_count() {
        let values = vec![1.0, 2.0, 3.0, 4.0];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 4);
        assert_eq!(stats.min, 1.0);
        assert_eq!(stats.max, 4.0);
        assert_eq!(stats.avg, 2.5);
        assert_eq!(stats.median, 2.5); // Average of 2.0 and 3.0
    }

    #[test]
    fn test_stats_unsorted_input() {
        let values = vec![5.0, 1.0, 3.0, 2.0, 4.0];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 5);
        assert_eq!(stats.min, 1.0);
        assert_eq!(stats.max, 5.0);
        assert_eq!(stats.avg, 3.0);
        assert_eq!(stats.median, 3.0);
    }

    #[test]
    fn test_stats_with_duplicates() {
        let values = vec![1.0, 2.0, 2.0, 3.0, 3.0, 3.0, 4.0];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 7);
        assert_eq!(stats.min, 1.0);
        assert_eq!(stats.max, 4.0);
        assert_eq!(stats.median, 3.0);
    }

    #[test]
    fn test_stats_filters_nan() {
        let values = vec![1.0, f64::NAN, 2.0, 3.0, f64::NAN, 4.0];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 4); // Only 4 valid values
        assert_eq!(stats.min, 1.0);
        assert_eq!(stats.max, 4.0);
        assert_eq!(stats.avg, 2.5);
    }

    #[test]
    fn test_stats_filters_infinity() {
        let values = vec![1.0, f64::INFINITY, 2.0, 3.0, f64::NEG_INFINITY, 4.0];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 4); // Only 4 finite values
        assert_eq!(stats.min, 1.0);
        assert_eq!(stats.max, 4.0);
        assert_eq!(stats.avg, 2.5);
    }

    #[test]
    fn test_stats_all_nan() {
        let values = vec![f64::NAN, f64::NAN, f64::NAN];
        let stats = Stats::from_values(&values);
        assert!(stats.is_none());
    }

    #[test]
    fn test_stats_all_infinity() {
        let values = vec![f64::INFINITY, f64::NEG_INFINITY, f64::INFINITY];
        let stats = Stats::from_values(&values);
        assert!(stats.is_none());
    }

    #[test]
    fn test_percentile_p50() {
        let values = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0];
        let stats = Stats::from_values(&values).unwrap();

        // Median should be average of 5 and 6
        assert_eq!(stats.median, 5.5);
    }

    #[test]
    fn test_percentile_p95() {
        let values = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0];
        let stats = Stats::from_values(&values).unwrap();

        // P95 should be between 9 and 10, closer to 10
        // rank = 0.95 * (10 - 1) = 8.55
        // interpolate between index 8 (value 9.0) and index 9 (value 10.0)
        // 9.0 + 0.55 * (10.0 - 9.0) = 9.55
        assert!((stats.p95 - 9.55).abs() < 0.01);
    }

    #[test]
    fn test_percentile_p99() {
        let values = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0];
        let stats = Stats::from_values(&values).unwrap();

        // P99 should be between 9 and 10, very close to 10
        // rank = 0.99 * (10 - 1) = 8.91
        // interpolate between index 8 (value 9.0) and index 9 (value 10.0)
        // 9.0 + 0.91 * (10.0 - 9.0) = 9.91
        assert!((stats.p99 - 9.91).abs() < 0.01);
    }

    #[test]
    fn test_percentile_boundary_cases() {
        let values = vec![1.0, 2.0, 3.0];
        let stats = Stats::from_values(&values).unwrap();

        // For 3 values:
        // P95: rank = 0.95 * 2 = 1.9, interpolate between index 1 and 2
        // 2.0 + 0.9 * (3.0 - 2.0) = 2.9
        assert!((stats.p95 - 2.9).abs() < 0.01);
    }

    #[test]
    fn test_stats_large_dataset() {
        let values: Vec<f64> = (1..=1000).map(|x| x as f64).collect();
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 1000);
        assert_eq!(stats.min, 1.0);
        assert_eq!(stats.max, 1000.0);
        assert_eq!(stats.avg, 500.5);
        assert_eq!(stats.median, 500.5); // Average of 500 and 501

        // P95 should be around 950
        assert!((stats.p95 - 950.05).abs() < 0.1);

        // P99 should be around 990
        assert!((stats.p99 - 990.01).abs() < 0.1);
    }

    #[test]
    fn test_stats_negative_values() {
        let values = vec![-10.0, -5.0, 0.0, 5.0, 10.0];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 5);
        assert_eq!(stats.min, -10.0);
        assert_eq!(stats.max, 10.0);
        assert_eq!(stats.avg, 0.0);
        assert_eq!(stats.median, 0.0);
    }

    #[test]
    fn test_stats_very_small_values() {
        let values = vec![0.0001, 0.0002, 0.0003, 0.0004, 0.0005];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 5);
        assert_eq!(stats.min, 0.0001);
        assert_eq!(stats.max, 0.0005);
        assert!((stats.avg - 0.0003).abs() < 1e-10);
        assert_eq!(stats.median, 0.0003);
    }

    #[test]
    fn test_stats_very_large_values() {
        let values = vec![1e10, 2e10, 3e10, 4e10, 5e10];
        let stats = Stats::from_values(&values).unwrap();

        assert_eq!(stats.count, 5);
        assert_eq!(stats.min, 1e10);
        assert_eq!(stats.max, 5e10);
        assert_eq!(stats.avg, 3e10);
        assert_eq!(stats.median, 3e10);
    }

    #[test]
    fn test_packet_info_stores_timestamps() {
        let sent = 1_000_000_000;
        let received = 1_010_000_000; // 10ms later (10 million nanoseconds)

        let info = PacketInfo {
            sent_nanos: sent,
            received_nanos: received,
        };

        assert_eq!(info.sent_nanos, sent);
        assert_eq!(info.received_nanos, received);

        // Verify latency calculation
        let latency_ms = (info.received_nanos - info.sent_nanos) as f64 / 1_000_000.0;
        assert_eq!(latency_ms, 10.0);
    }

    #[test]
    fn test_stream_stats_latency_calculation() {
        use crate::packet::Packet;

        let stream_id = Uuid::new_v4();
        let mut stats = StreamStats::new(stream_id, 3);

        // Create packets with known sent timestamps
        let base_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;

        // Simulate packets sent at different times
        let mut packet1 = Packet::new(stream_id, 0, 3, 64);
        packet1.timestamp_nanos = base_time;

        let mut packet2 = Packet::new(stream_id, 1, 3, 64);
        packet2.timestamp_nanos = base_time + 5_000_000; // 5ms later

        let mut packet3 = Packet::new(stream_id, 2, 3, 64);
        packet3.timestamp_nanos = base_time + 10_000_000; // 10ms later

        // Add packets (this will record received time)
        stats.add_packet(&packet1);
        std::thread::sleep(std::time::Duration::from_millis(5));
        stats.add_packet(&packet2);
        std::thread::sleep(std::time::Duration::from_millis(5));
        stats.add_packet(&packet3);

        // Verify packets were stored
        assert_eq!(stats.received_count(), 3);

        // Verify each packet has both sent and received timestamps
        for (_seq, info) in &stats.packets {
            assert!(info.received_nanos > info.sent_nanos,
                "Received time should be after sent time");
        }
    }

    #[test]
    fn test_latency_excludes_negative_values() {
        let stream_id = Uuid::new_v4();
        let mut stats = StreamStats::new(stream_id, 2);

        let current_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;

        // Create a packet with future sent time (should be excluded)
        let mut packet1 = Packet::new(stream_id, 0, 2, 64);
        packet1.timestamp_nanos = current_time + 1_000_000_000; // 1 second in future

        // Create a normal packet
        let mut packet2 = Packet::new(stream_id, 1, 2, 64);
        packet2.timestamp_nanos = current_time - 10_000_000; // 10ms in past

        stats.add_packet(&packet1);
        stats.add_packet(&packet2);

        assert_eq!(stats.received_count(), 2);

        // The first packet should have negative latency (received < sent)
        // which should be filtered out by the latency calculation
        let packet1_info = stats.packets.get(&0).unwrap();
        assert!(packet1_info.received_nanos < packet1_info.sent_nanos,
            "Packet with future timestamp should have negative latency");
    }
}
