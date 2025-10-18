mod analysis;
mod client;
mod models;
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
#[allow(clippy::large_enum_variant)] // Client args are only created once at startup
enum Commands {
    /// Run in server mode to receive and analyze packets
    Server {
        /// Port to listen on (ignored if --https is enabled, which uses 443)
        #[arg(short, long, default_value = "8080")]
        port: u16,

        /// Enable HTTPS with Let's Encrypt
        #[arg(long)]
        https: bool,

        /// Domain name for Let's Encrypt certificate (required if --https)
        #[arg(long, required_if_eq("https", "true"))]
        domain: Option<String>,

        /// Contact email for Let's Encrypt (required if --https)
        #[arg(long, required_if_eq("https", "true"))]
        email: Option<String>,

        /// Directory to cache Let's Encrypt certificates
        #[arg(long, default_value = "./certs")]
        cert_cache_dir: String,

        /// Use Let's Encrypt production environment (defaults to staging for safety)
        #[arg(long)]
        acme_production: bool,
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
        #[arg(short, long, conflicts_with = "target_request_size")]
        packets_per_request: Option<usize>,

        /// Target size for each HTTP request in bytes (automatically calculates packets needed)
        #[arg(long, conflicts_with = "packets_per_request")]
        target_request_size: Option<usize>,

        /// Size of payload in each packet (bytes)
        #[arg(long, default_value = "1024")]
        packet_payload_size: usize,

        /// Maximum size of HTTP request body (bytes)
        #[arg(long)]
        max_request_size: Option<usize>,

        /// Delay between requests in milliseconds
        #[arg(short, long)]
        delay_ms: Option<u64>,

        /// Request timeout in seconds (default: 30)
        #[arg(long)]
        timeout_secs: Option<u64>,

        /// Simulate packet drops (0-100 percent)
        #[arg(long)]
        simulate_drop_percent: Option<f64>,

        /// Simulate packet corruption via bad CRC (0-100 percent)
        #[arg(long)]
        simulate_corrupt_percent: Option<f64>,

        /// Simulate duplicate packets (0-100 percent)
        #[arg(long)]
        simulate_duplicate_percent: Option<f64>,

        /// Simulate truncated packets (0-100 percent)
        #[arg(long)]
        simulate_truncate_percent: Option<f64>,

        /// Override DNS resolution to connect to a specific IP address
        #[arg(long)]
        target_ip: Option<String>,

        /// Use Cloudflare region from local-ip-ranges.csv (e.g., "Portland", "Amsterdam", "US-OR")
        #[arg(long, conflicts_with = "target_ip")]
        cloudflare_region: Option<String>,

        /// Print Cloudflare datacenter info before running test (fetches /cdn-cgi/trace)
        #[arg(long)]
        print_colo: bool,

        /// Accept invalid HTTPS certificates (useful for testing with staging certificates)
        #[arg(long)]
        accept_invalid_certs: bool,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Server { port, https, domain, email, cert_cache_dir, acme_production } => {
            let config = server::ServerConfig {
                port,
                https,
                domain,
                email,
                cert_cache_dir,
                acme_production,
            };
            let server = server::Server::new(config);
            server.run().await?;
        }
        Commands::Client {
            url,
            threads,
            requests_per_thread,
            packets_per_request,
            target_request_size,
            packet_payload_size,
            max_request_size,
            delay_ms,
            timeout_secs,
            simulate_drop_percent,
            simulate_corrupt_percent,
            simulate_duplicate_percent,
            simulate_truncate_percent,
            target_ip,
            cloudflare_region,
            print_colo,
            accept_invalid_certs,
        } => {
            let config = client::ClientConfig {
                url,
                threads,
                requests_per_thread,
                packets_per_request,
                target_request_size,
                packet_payload_size,
                max_request_size,
                delay_ms,
                timeout_secs,
                simulate_drop_percent,
                simulate_corrupt_percent,
                simulate_duplicate_percent,
                simulate_truncate_percent,
                target_ip,
                cloudflare_region,
                print_colo,
                accept_invalid_certs,
            };

            let client = client::Client::new(config);
            client.run().await?;
        }
    }

    Ok(())
}
