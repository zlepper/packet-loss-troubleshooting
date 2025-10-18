mod analysis;
mod client;
mod packet;
mod server;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "cloudflare-troubleshooting")]
#[command(about = "Network packet troubleshooting tool for detecting packet loss and corruption", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run in server mode to receive and analyze packets
    Server {
        /// Port to listen on
        #[arg(short, long, default_value = "8080")]
        port: u16,
    },
    /// Run in client mode to send packets
    Client {
        /// Target URL to send packets to
        #[arg(short, long)]
        url: String,

        /// Number of parallel threads
        #[arg(short, long, default_value = "4")]
        threads: usize,

        /// Number of HTTP requests each thread should send
        #[arg(short, long, default_value = "100")]
        requests_per_thread: usize,

        /// Number of packets to include in each HTTP request
        #[arg(short, long, default_value = "10")]
        packets_per_request: usize,

        /// Size of payload in each packet (bytes)
        #[arg(long, default_value = "1024")]
        packet_payload_size: usize,

        /// Maximum size of HTTP request body (bytes)
        #[arg(long)]
        max_request_size: Option<usize>,

        /// Delay between requests in milliseconds
        #[arg(short, long)]
        delay_ms: Option<u64>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Server { port } => {
            let server = server::Server::new(port);
            server.run().await?;
        }
        Commands::Client {
            url,
            threads,
            requests_per_thread,
            packets_per_request,
            packet_payload_size,
            max_request_size,
            delay_ms,
        } => {
            let config = client::ClientConfig {
                url,
                threads,
                requests_per_thread,
                packets_per_request,
                packet_payload_size,
                max_request_size,
                delay_ms,
            };

            let client = client::Client::new(config);
            client.run().await?;
        }
    }

    Ok(())
}
