use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;

use crate::analysis::ServerAnalyzer;
use crate::models::RequestStats;
use crate::packet::{PacketParser, ParseError};

pub struct Server {
    port: u16,
    analyzer: ServerAnalyzer,
}

/// Detect gaps in sequence IDs and return (expected_count, gap_count)
fn detect_sequence_gaps(sequence_ids: &[u64], packets_received: usize) -> (usize, usize) {
    if sequence_ids.is_empty() {
        return (packets_received, 0);
    }

    let mut sorted_ids = sequence_ids.to_vec();
    sorted_ids.sort_unstable();

    let min_seq = sorted_ids[0];
    let max_seq = sorted_ids[sorted_ids.len() - 1];
    let packets_expected = (max_seq - min_seq + 1) as usize;

    // Handle duplicates: if we received more packets than expected, there are no gaps
    let gaps_detected = if packets_expected > packets_received {
        packets_expected - packets_received
    } else {
        0
    };

    (packets_expected, gaps_detected)
}

impl Server {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            analyzer: ServerAnalyzer::new(),
        }
    }

    pub async fn run(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, self.port));
        let listener = TcpListener::bind(addr).await?;

        println!("Server listening on http://{}", addr);
        println!("Waiting for packets... (Press Ctrl+C to view statistics and exit)\n");

        let analyzer = Arc::new(self.analyzer);

        loop {
            tokio::select! {
                result = listener.accept() => {
                    match result {
                        Ok((stream, _)) => {
                            let io = TokioIo::new(stream);
                            let analyzer = analyzer.clone();

                            tokio::task::spawn(async move {
                                if let Err(err) = http1::Builder::new()
                                    .serve_connection(
                                        io,
                                        service_fn(move |req| handle_request(req, analyzer.clone())),
                                    )
                                    .await
                                {
                                    eprintln!("Error serving connection: {:?}", err);
                                }
                            });
                        }
                        Err(e) => {
                            eprintln!("Error accepting connection: {:?}", e);
                        }
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    println!("\n\nReceived Ctrl+C, shutting down...\n");
                    print_final_report(&analyzer);
                    break;
                }
            }
        }

        Ok(())
    }
}

async fn handle_request(
    req: Request<Incoming>,
    analyzer: Arc<ServerAnalyzer>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    if req.method() != hyper::Method::POST {
        return Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::from("Only POST allowed")))
            .unwrap());
    }

    // Extract Content-Length header before consuming the body
    let content_length = req
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok());

    // Read body chunk-by-chunk with timeout to handle Content-Length > actual body
    let mut body_bytes = Vec::new();
    let mut body = req.into_body();
    let mut timed_out = false;

    loop {
        // Timeout on each frame read - if no data comes for 2 seconds, assume we're done
        let frame_result = tokio::time::timeout(
            Duration::from_secs(2),
            body.frame()
        ).await;

        match frame_result {
            Ok(Some(Ok(frame))) => {
                // Got a frame, extract data if it's a data frame
                if let Ok(data) = frame.into_data() {
                    body_bytes.extend_from_slice(&data);
                }
            }
            Ok(Some(Err(e))) => {
                eprintln!("ERROR: Failed to read body frame: {:?}", e);
                break;
            }
            Ok(None) => {
                // No more frames - body complete
                break;
            }
            Err(_) => {
                // Timeout waiting for next frame
                eprintln!("WARNING: Timeout waiting for body data - Content-Length likely exceeds actual body");
                timed_out = true;
                break;
            }
        }
    }

    let body = Bytes::from(body_bytes);
    let bytes_received = body.len();

    // Parse packets from body
    let mut parser = PacketParser::new();
    parser.add_data(&body);

    let mut packets_received = 0;
    let mut corrupted = 0;
    let mut sequence_ids = Vec::new();

    let mut stream_id = None;

    loop {
        match parser.parse_next() {
            Ok(Some(packet)) => {
                if stream_id.is_none() {
                    stream_id = Some(packet.stream_id);
                }
                sequence_ids.push(packet.sequence_id);
                packets_received += 1;
                analyzer.add_packet(&packet);
            }
            Ok(None) => {
                // No more complete packets
                break;
            }
            Err(ParseError::Crc) => {
                corrupted += 1;
                eprintln!("ERROR: Invalid CRC detected");
            }
            Err(ParseError::StartMagic) => {
                corrupted += 1;
                eprintln!("ERROR: Invalid start magic");
            }
            Err(ParseError::EndMagic) => {
                corrupted += 1;
                eprintln!("ERROR: Invalid end magic");
            }
        }
    }

    // Check for gaps in sequence IDs
    let (packets_expected, gaps_detected) = detect_sequence_gaps(&sequence_ids, packets_received);

    // Compare Content-Length header vs actual bytes received
    // This detects truncated/incomplete request bodies
    let bytes_mismatch = if let Some(expected) = content_length {
        if expected != bytes_received {
            eprintln!(
                "ERROR: Content-Length ({}) != bytes received ({}) - truncated request body!",
                expected, bytes_received
            );
            true
        } else {
            false
        }
    } else {
        false
    };

    let stats = RequestStats {
        packets_received,
        packets_expected,
        packets_missing: gaps_detected,
        packets_corrupted: corrupted,
        bytes_expected: content_length,
        bytes_received,
    };

    let response_json = serde_json::to_string(&stats).unwrap_or_else(|_| "{}".to_string());

    let status = if corrupted > 0 || gaps_detected > 0 || bytes_mismatch || timed_out {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };

    Ok(Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(response_json)))
        .unwrap())
}

fn print_final_report(analyzer: &ServerAnalyzer) {
    println!("\n========================================");
    println!("         FINAL SERVER REPORT");
    println!("========================================");
    analyzer.print_all_summaries();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_sequence_gaps_no_gaps() {
        let sequence_ids = vec![0, 1, 2, 3, 4];
        let (expected, gaps) = detect_sequence_gaps(&sequence_ids, 5);
        assert_eq!(expected, 5);
        assert_eq!(gaps, 0);
    }

    #[test]
    fn test_detect_sequence_gaps_with_gaps() {
        let sequence_ids = vec![0, 2, 4]; // Missing 1 and 3
        let (expected, gaps) = detect_sequence_gaps(&sequence_ids, 3);
        assert_eq!(expected, 5); // 0 to 4 = 5 packets
        assert_eq!(gaps, 2); // Missing 2 packets
    }

    #[test]
    fn test_detect_sequence_gaps_single_gap() {
        let sequence_ids = vec![0, 1, 3, 4]; // Missing 2
        let (expected, gaps) = detect_sequence_gaps(&sequence_ids, 4);
        assert_eq!(expected, 5);
        assert_eq!(gaps, 1);
    }

    #[test]
    fn test_detect_sequence_gaps_empty() {
        let sequence_ids: Vec<u64> = vec![];
        let (expected, gaps) = detect_sequence_gaps(&sequence_ids, 0);
        assert_eq!(expected, 0);
        assert_eq!(gaps, 0);
    }

    #[test]
    fn test_detect_sequence_gaps_single_packet() {
        let sequence_ids = vec![42];
        let (expected, gaps) = detect_sequence_gaps(&sequence_ids, 1);
        assert_eq!(expected, 1);
        assert_eq!(gaps, 0);
    }

    #[test]
    fn test_detect_sequence_gaps_large_gap() {
        let sequence_ids = vec![0, 100]; // Missing 1-99
        let (expected, gaps) = detect_sequence_gaps(&sequence_ids, 2);
        assert_eq!(expected, 101); // 0 to 100 = 101 packets
        assert_eq!(gaps, 99); // Missing 99 packets
    }

    #[test]
    fn test_detect_sequence_gaps_unordered() {
        let sequence_ids = vec![4, 2, 0, 3, 1]; // Unordered but no gaps
        let (expected, gaps) = detect_sequence_gaps(&sequence_ids, 5);
        assert_eq!(expected, 5);
        assert_eq!(gaps, 0);
    }

    #[test]
    fn test_detect_sequence_gaps_duplicates() {
        let sequence_ids = vec![0, 1, 1, 2, 2, 2]; // Duplicates
        let (expected, gaps) = detect_sequence_gaps(&sequence_ids, 6);
        assert_eq!(expected, 3); // 0 to 2 = 3 unique positions
        assert_eq!(gaps, 0); // Actually received more than expected (duplicates)
    }

}
