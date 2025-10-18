use std::net::SocketAddr;
use std::sync::Arc;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use serde::Serialize;

use crate::analysis::ServerAnalyzer;
use crate::packet::{PacketParser, ParseError};

#[derive(Serialize)]
struct RequestStats {
    packets_received: usize,
    packets_expected: usize,
    packets_missing: usize,
    packets_corrupted: usize,
}

pub struct Server {
    port: u16,
    analyzer: ServerAnalyzer,
}

impl Server {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            analyzer: ServerAnalyzer::new(),
        }
    }

    pub async fn run(self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let addr = SocketAddr::from(([0, 0, 0, 0], self.port));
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

    // Read the entire body
    let body = req.collect().await?.to_bytes();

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
            Err(ParseError::InvalidCrc) => {
                corrupted += 1;
                eprintln!("ERROR: Invalid CRC detected");
            }
            Err(ParseError::InvalidStartMagic) => {
                corrupted += 1;
                eprintln!("ERROR: Invalid start magic");
            }
            Err(ParseError::InvalidEndMagic) => {
                corrupted += 1;
                eprintln!("ERROR: Invalid end magic");
            }
            Err(ParseError::PayloadLengthMismatch) => {
                corrupted += 1;
                eprintln!("ERROR: Payload length mismatch");
            }
            Err(ParseError::Incomplete) => {
                // This shouldn't happen since we have the full body
                break;
            }
        }
    }

    // Check for gaps in sequence IDs
    let mut packets_expected = packets_received;
    let mut gaps_detected = 0;

    if !sequence_ids.is_empty() {
        sequence_ids.sort();
        let min_seq = *sequence_ids.first().unwrap();
        let max_seq = *sequence_ids.last().unwrap();
        packets_expected = (max_seq - min_seq + 1) as usize;
        gaps_detected = packets_expected - packets_received;
    }

    // Print a summary of what was received in this request
    if packets_received > 0 || corrupted > 0 {
        let gap_msg = if gaps_detected > 0 {
            format!(", {} missing", gaps_detected)
        } else {
            String::new()
        };
        let corrupt_msg = if corrupted > 0 {
            format!(", {} corrupted", corrupted)
        } else {
            String::new()
        };

        println!(
            "Request: {} packets received{}{}, stream={}",
            packets_received,
            gap_msg,
            corrupt_msg,
            stream_id.map(|id| id.to_string()).unwrap_or_else(|| "unknown".to_string())
        );
    }

    let stats = RequestStats {
        packets_received,
        packets_expected,
        packets_missing: gaps_detected,
        packets_corrupted: corrupted,
    };

    let response_json = serde_json::to_string(&stats).unwrap_or_else(|_| "{}".to_string());

    let status = if corrupted > 0 || gaps_detected > 0 {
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
