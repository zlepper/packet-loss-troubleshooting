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

pub struct ServerConfig {
    pub port: u16,
    pub https: bool,
    pub domain: Option<String>,
    pub email: Option<String>,
    pub cert_cache_dir: String,
    pub acme_production: bool,
}

pub struct Server {
    config: ServerConfig,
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
    let gaps_detected = packets_expected.saturating_sub(packets_received);

    (packets_expected, gaps_detected)
}

impl Server {
    pub fn new(config: ServerConfig) -> Self {
        Self {
            config,
            analyzer: ServerAnalyzer::new(),
        }
    }

    pub async fn run(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let analyzer = Arc::new(self.analyzer);
        let config = self.config;

        if config.https {
            // HTTPS mode with Let's Encrypt
            Self::run_https_impl(config, analyzer).await
        } else {
            // HTTP mode
            Self::run_http_impl(config, analyzer).await
        }
    }

    fn spawn_connection_handler<T>(io: TokioIo<T>, analyzer: Arc<ServerAnalyzer>)
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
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

    fn handle_shutdown(analyzer: &ServerAnalyzer) {
        println!("\n\nReceived Ctrl+C, shutting down...\n");
        print_final_report(analyzer);
    }

    async fn run_http_impl(config: ServerConfig, analyzer: Arc<ServerAnalyzer>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, config.port));
        let listener = TcpListener::bind(addr).await?;

        println!("Server listening on http://{}", addr);
        println!("Waiting for packets... (Press Ctrl+C to view statistics and exit)\n");

        loop {
            tokio::select! {
                result = listener.accept() => {
                    match result {
                        Ok((stream, _)) => {
                            Self::spawn_connection_handler(TokioIo::new(stream), analyzer.clone());
                        }
                        Err(e) => {
                            eprintln!("Error accepting connection: {:?}", e);
                        }
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    Self::handle_shutdown(&analyzer);
                    break;
                }
            }
        }

        Ok(())
    }

    async fn run_https_impl(config: ServerConfig, analyzer: Arc<ServerAnalyzer>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use rustls_acme::caches::DirCache;
        use rustls_acme::AcmeConfig;
        use tokio_stream::wrappers::TcpListenerStream;
        use tokio_stream::StreamExt as TokioStreamExt;
        use futures::stream::StreamExt;
        use tokio_util::compat::{TokioAsyncReadCompatExt, FuturesAsyncReadCompatExt};

        let domain = config.domain.as_ref().unwrap().clone();
        let email = config.email.as_ref().unwrap().clone();

        println!("Starting HTTPS server with Let's Encrypt for domain: {}", domain);
        println!("Contact email: {}", email);
        println!("Certificate cache directory: {}", config.cert_cache_dir);
        if config.acme_production {
            println!("Using Let's Encrypt PRODUCTION environment");
        } else {
            println!("⚠️  Using Let's Encrypt STAGING environment (certificates will not be trusted!)");
            println!("⚠️  Use --acme-production flag for production certificates");
        }
        println!();

        // Create certificate cache directory if it doesn't exist
        tokio::fs::create_dir_all(&config.cert_cache_dir).await?;

        // Bind TCP listener for HTTPS (port 443)
        let addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 443));
        let tcp_listener = TcpListener::bind(addr).await?;
        let tcp_stream = TokioStreamExt::map(TcpListenerStream::new(tcp_listener), |result| {
            result.map(|stream| stream.compat())
        });

        // Configure ACME
        let mut acme_config = AcmeConfig::new(vec![domain.clone()])
            .contact([format!("mailto:{}", email)])
            .cache(DirCache::new(config.cert_cache_dir.clone()));

        if config.acme_production {
            acme_config = acme_config.directory_lets_encrypt(true);
        }

        let mut tls_acceptor = acme_config.incoming(tcp_stream, Vec::new());

        println!("Server listening on https://{}:443", domain);
        println!("Waiting for packets... (Press Ctrl+C to view statistics and exit)\n");

        loop {
            tokio::select! {
                result = StreamExt::next(&mut tls_acceptor) => {
                    match result {
                        Some(Ok(tls_stream)) => {
                            Self::spawn_connection_handler(TokioIo::new(tls_stream.compat()), analyzer.clone());
                        }
                        Some(Err(e)) => {
                            eprintln!("Error accepting TLS connection: {:?}", e);
                        }
                        None => {
                            break;
                        }
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    Self::handle_shutdown(&analyzer);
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
    let mut body_bytes = Vec::with_capacity(content_length.unwrap_or(102400));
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
    let mut parser = PacketParser::new(&body);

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
