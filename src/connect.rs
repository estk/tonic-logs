use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::cli::Args;
use crate::inspect::{self, TlsInfo};
use crate::timed_io::{IoDirection, TimedStream};
use crate::tls_config;

#[derive(Debug, Clone, Serialize)]
pub struct Timings {
    /// Microseconds for each phase
    pub dns_us: u64,
    pub tcp_us: u64,
    pub tls_us: u64,
    pub tls_sub_phases: Option<TlsSubPhases>,
    pub h2_us: Option<u64>,
    pub total_us: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsSubPhases {
    /// Time to build TLS ClientConfig (cert loading, root store, provider init)
    pub config_build_us: u64,
    /// Time spent in ClientConnection::new() — ECDH key generation, crypto init
    pub key_generation_us: u64,
    /// Time to write ClientHello bytes to the network
    pub client_hello_send_us: u64,
    /// Time waiting for server response (network RTT + server processing)
    pub server_flight_us: u64,
    /// Time for client to process server response and send Finished
    pub client_finish_us: u64,
}

#[derive(Debug, Serialize)]
pub struct ConnectionResult {
    pub target: String,
    pub resolved_addr: SocketAddr,
    pub timings: Timings,
    pub tls_info: TlsInfo,
    pub h2_negotiated: bool,
    pub h2_error: Option<String>,
}

/// First connection: builds config and measures config build time.
/// Returns (result, config) so config can be reused for subsequent connections.
pub async fn connect(args: &Args) -> anyhow::Result<(ConnectionResult, rustls::ClientConfig)> {
    // Time config build as a TLS sub-phase
    let config_start = Instant::now();
    let tls_config = tls_config::build_tls_config(args)?;
    let config_build_us = config_start.elapsed().as_micros() as u64;

    let result = connect_inner(args, tls_config.clone(), config_build_us).await?;
    Ok((result, tls_config))
}

/// Subsequent connections: reuses an existing config (config_build_us = 0).
pub async fn connect_with_config(
    args: &Args,
    config: &rustls::ClientConfig,
) -> anyhow::Result<ConnectionResult> {
    connect_inner(args, config.clone(), 0).await
}

async fn connect_inner(
    args: &Args,
    tls_config: rustls::ClientConfig,
    config_build_us: u64,
) -> anyhow::Result<ConnectionResult> {
    let total_start = Instant::now();

    // Phase 1: DNS resolution
    tracing::info!("resolving DNS for {}", args.target);
    let dns_start = Instant::now();
    let addr = dns_resolve(&args.target).await?;
    let dns_dur = dns_start.elapsed();
    tracing::info!(?addr, ?dns_dur, "DNS resolved");

    // Phase 2: TCP connect
    tracing::info!(%addr, "connecting TCP");
    let tcp_start = Instant::now();
    let tcp_stream = tcp_connect(addr, args.timeout).await?;
    let tcp_dur = tcp_start.elapsed();
    tracing::info!(?tcp_dur, "TCP connected");

    // Phase 3: TLS handshake
    let server_name = resolve_server_name(args)?;
    tracing::info!(?server_name, "starting TLS handshake");
    let tls_start = Instant::now();
    let tls_stream = tls_handshake(tcp_stream, tls_config, server_name).await?;
    let tls_end = Instant::now();
    let tls_dur = tls_end.duration_since(tls_start);
    tracing::info!(?tls_dur, "TLS handshake complete");

    // Inspect TLS session
    let tls_info = inspect::inspect_tls(&tls_stream)?;

    // Extract TLS sub-phases from I/O event timestamps
    let tls_sub_phases = {
        let (timed, _) = tls_stream.get_ref();
        compute_sub_phases(
            tls_start,
            tls_end,
            config_build_us,
            timed.first_poll_at,
            &timed.events,
        )
    };

    // Phase 4: HTTP/2 handshake
    tracing::info!("starting HTTP/2 handshake");
    let h2_start = Instant::now();
    let h2_result = h2_handshake(tls_stream, args.timeout).await;
    let h2_dur = h2_start.elapsed();

    let (h2_negotiated, h2_error, h2_us) = match h2_result {
        Ok(()) => {
            tracing::info!(?h2_dur, "HTTP/2 handshake complete");
            (true, None, Some(h2_dur.as_micros() as u64))
        }
        Err(e) => {
            tracing::warn!(?h2_dur, error = %e, "HTTP/2 handshake failed");
            (false, Some(e.to_string()), Some(h2_dur.as_micros() as u64))
        }
    };

    Ok(ConnectionResult {
        target: args.target.clone(),
        resolved_addr: addr,
        timings: Timings {
            dns_us: dns_dur.as_micros() as u64,
            tcp_us: tcp_dur.as_micros() as u64,
            tls_us: tls_dur.as_micros() as u64,
            tls_sub_phases,
            h2_us,
            total_us: total_start.elapsed().as_micros() as u64,
        },
        tls_info,
        h2_negotiated,
        h2_error,
    })
}

async fn dns_resolve(target: &str) -> anyhow::Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(target)
        .await
        .with_context(|| format!("DNS resolution failed for {target}"))?
        .collect();

    tracing::debug!(?addrs, "all resolved addresses");

    addrs
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("DNS resolved no addresses for {target}"))
}

async fn tcp_connect(addr: SocketAddr, timeout_secs: u64) -> anyhow::Result<TcpStream> {
    let timeout = Duration::from_secs(timeout_secs);
    let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .with_context(|| format!("TCP connect to {addr} timed out after {timeout_secs}s"))?
        .with_context(|| format!("TCP connect to {addr} failed"))?;

    // Disable Nagle's algorithm for latency
    stream.set_nodelay(true).ok();

    Ok(stream)
}

fn resolve_server_name(args: &Args) -> anyhow::Result<ServerName<'static>> {
    let host = if let Some(name) = &args.server_name {
        name.clone()
    } else {
        strip_port(&args.target)
    };

    ServerName::try_from(host).map_err(|e| anyhow::anyhow!("invalid server name: {e}"))
}

/// Strip port from a host:port string, handling IPv6 bracket notation.
fn strip_port(target: &str) -> String {
    if target.starts_with('[') {
        // IPv6 bracket notation: [addr]:port or [addr]
        target
            .split_once(']')
            .map(|(addr, _rest)| format!("{addr}]"))
            .unwrap_or_else(|| target.to_string())
    } else {
        target
            .rsplit_once(':')
            .map(|(h, _)| h.to_string())
            .unwrap_or_else(|| target.to_string())
    }
}

async fn tls_handshake(
    tcp_stream: TcpStream,
    config: rustls::ClientConfig,
    server_name: ServerName<'static>,
) -> anyhow::Result<tokio_rustls::client::TlsStream<TimedStream>> {
    let timed = TimedStream::new(tcp_stream);
    let connector = TlsConnector::from(Arc::new(config));
    connector
        .connect(server_name, timed)
        .await
        .context("TLS handshake failed")
}

/// Compute TLS handshake sub-phases from I/O event timestamps.
///
/// For TLS 1.3 the I/O pattern is:
///   Write(ClientHello) → Read(ServerHello + server flight) → Write(Client Finished)
///
/// We split into five sub-phases:
///   1. Config build:      measured externally (cert loading, root store, provider init)
///   2. Key generation:    handshake start → first poll (ClientConnection::new)
///   3. ClientHello send:  first poll → last write before first read
///   4. Server processing: last write before first read → last read before next write
///   5. Client finish:     last read → handshake end
fn compute_sub_phases(
    handshake_start: Instant,
    handshake_end: Instant,
    config_build_us: u64,
    first_poll_at: Option<Instant>,
    events: &[crate::timed_io::IoEvent],
) -> Option<TlsSubPhases> {
    let first_poll = first_poll_at?;

    // Find the first read event (marks end of ClientHello send)
    let first_read_idx = events
        .iter()
        .position(|e| matches!(e.direction, IoDirection::Read))?;

    // Last write before first read = ClientHello fully sent
    let client_hello_end = events[..first_read_idx]
        .iter()
        .rfind(|e| matches!(e.direction, IoDirection::Write))?
        .timestamp;

    // Find where server flight ends: last read before the next write after reads begin
    let server_flight_end_idx = match events[first_read_idx..]
        .iter()
        .position(|e| matches!(e.direction, IoDirection::Write))
    {
        Some(offset) => first_read_idx + offset - 1,
        None => events.len() - 1,
    };

    let server_flight_end = events[server_flight_end_idx].timestamp;

    Some(TlsSubPhases {
        config_build_us,
        key_generation_us: first_poll.duration_since(handshake_start).as_micros() as u64,
        client_hello_send_us: client_hello_end.duration_since(first_poll).as_micros() as u64,
        server_flight_us: server_flight_end
            .duration_since(client_hello_end)
            .as_micros() as u64,
        client_finish_us: handshake_end.duration_since(server_flight_end).as_micros() as u64,
    })
}

async fn h2_handshake(
    tls_stream: tokio_rustls::client::TlsStream<TimedStream>,
    timeout_secs: u64,
) -> anyhow::Result<()> {
    let timeout = Duration::from_secs(timeout_secs);

    let fut = async {
        let (client, h2_conn) = h2::client::handshake(tls_stream)
            .await
            .context("HTTP/2 handshake failed")?;

        // Spawn the connection driver — it needs to run for h2 to work
        let conn_handle = tokio::spawn(async move {
            if let Err(e) = h2_conn.await {
                tracing::debug!(error = %e, "HTTP/2 connection closed");
            }
        });

        // Verify the connection is ready, then clean up
        let result = client.ready().await.context("HTTP/2 connection not ready");
        conn_handle.abort();
        result.map(|_| ())
    };

    tokio::time::timeout(timeout, fut)
        .await
        .with_context(|| format!("HTTP/2 handshake timed out after {timeout_secs}s"))?
}
