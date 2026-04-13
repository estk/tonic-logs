use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "tonic-logs",
    about = "Debug TLS connections to gRPC/HTTP servers"
)]
pub struct Args {
    /// Target host:port (e.g., api.example.com:443)
    pub target: String,

    /// CA certificate PEM file for custom root of trust
    #[arg(long, value_name = "FILE")]
    pub ca_cert: Option<PathBuf>,

    /// Client certificate PEM file (for mTLS)
    #[arg(long, value_name = "FILE", requires = "client_key")]
    pub client_cert: Option<PathBuf>,

    /// Client private key PEM file (for mTLS)
    #[arg(long, value_name = "FILE", requires = "client_cert")]
    pub client_key: Option<PathBuf>,

    /// Skip TLS certificate verification (DANGER)
    #[arg(long)]
    pub insecure: bool,

    /// Override SNI hostname (default: derived from target)
    #[arg(long)]
    pub server_name: Option<String>,

    /// Connection timeout in seconds
    #[arg(long, default_value = "10")]
    pub timeout: u64,

    /// Output format
    #[arg(long, value_enum, default_value = "pretty")]
    pub format: OutputFormat,

    /// Pre-warm the crypto provider before connecting (eliminates first-connection penalty)
    #[arg(long)]
    pub warmup: bool,

    /// Run the connection N times (reuses TLS config after first run)
    #[arg(long, default_value = "1")]
    pub repeat: u32,

    /// Enable verbose tracing output
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

#[derive(clap::ValueEnum, Clone, Debug)]
pub enum OutputFormat {
    Pretty,
    Json,
}
