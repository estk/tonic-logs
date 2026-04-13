mod cert;
mod cli;
mod connect;
mod inspect;
mod output;
mod timed_io;
mod tls_config;

use std::io::Write as _;

use clap::Parser;
use cli::{Args, OutputFormat};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    init_tracing(args.verbose);

    let mut stdout = std::io::stdout().lock();

    if args.warmup {
        let warmup_dur = pre_warm_crypto();
        writeln!(
            stdout,
            "\n  Crypto warmup: {:.2} ms",
            warmup_dur.as_micros() as f64 / 1_000.0
        )?;
    }

    // First connection: builds TLS config and measures config build time
    let (result, tls_config) = connect::connect(&args).await?;

    if args.repeat > 1 {
        output::render_repeat_header(&mut stdout, 1, args.repeat)?;
    }
    match args.format {
        OutputFormat::Pretty => output::render_pretty(&result, &mut stdout, args.insecure)?,
        OutputFormat::Json => output::render_json(&result, &mut stdout)?,
    }

    // Subsequent connections: reuse TLS config
    for i in 2..=args.repeat {
        let result = connect::connect_with_config(&args, &tls_config).await?;
        output::render_repeat_header(&mut stdout, i, args.repeat)?;
        match args.format {
            OutputFormat::Pretty => output::render_pretty(&result, &mut stdout, args.insecure)?,
            OutputFormat::Json => output::render_json(&result, &mut stdout)?,
        }
    }

    Ok(())
}

/// Trigger aws-lc-rs library initialization (FIPS self-tests, CPU feature
/// detection, RNG seeding) by generating a throwaway ECDH key.
fn pre_warm_crypto() -> std::time::Duration {
    let start = std::time::Instant::now();
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    // A single key generation forces the C library to fully initialize.
    let _ = provider.kx_groups[0].start();
    start.elapsed()
}

fn init_tracing(verbose: u8) {
    let filter = match verbose {
        0 => "warn",
        1 => "tonic_logs=info",
        2 => "tonic_logs=debug",
        _ => "tonic_logs=trace",
    };

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter)),
        )
        .with_target(false)
        .init();
}
