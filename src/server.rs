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

use crate::analysis::ServerAnalyzer;
use crate::packet::{PacketParser, ParseError};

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

    let mut stream_id = None;

    loop {
        match parser.parse_next() {
            Ok(Some(packet)) => {
                if stream_id.is_none() {
                    stream_id = Some(packet.stream_id);
                }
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

    // Print a summary of what was received in this request
    if packets_received > 0 || corrupted > 0 {
        println!(
            "Request: {} packets received{}, stream={}",
            packets_received,
            if corrupted > 0 { format!(", {} corrupted", corrupted) } else { String::new() },
            stream_id.map(|id| id.to_string()).unwrap_or_else(|| "unknown".to_string())
        );
    }

    let response_msg = format!(
        "OK: Received {} packets, {} corrupted\n",
        packets_received, corrupted
    );

    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::from(response_msg)))
        .unwrap())
}

fn print_final_report(analyzer: &ServerAnalyzer) {
    println!("\n========================================");
    println!("         FINAL SERVER REPORT");
    println!("========================================");
    analyzer.print_all_summaries();
}
