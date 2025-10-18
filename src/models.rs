use serde::{Deserialize, Serialize};

/// Statistics about packet reception in a single HTTP request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestStats {
    pub packets_received: usize,
    pub packets_expected: usize,
    pub packets_missing: usize,
    pub packets_corrupted: usize,
    pub bytes_expected: Option<usize>, // From Content-Length header
    pub bytes_received: usize,         // Actual body size received
}
