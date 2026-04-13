# tonic-logs

Debug TLS connections to gRPC/HTTP servers. Breaks down connection timing into
sub-phases so you can see exactly where latency comes from.

## Usage

```bash
tonic-logs <host:port> [OPTIONS]
```

### Examples

```bash
# Basic connection diagnosis
tonic-logs api.example.com:443

# Skip cert verification (self-signed / internal certs)
tonic-logs 172.31.29.90:443 --insecure

# Custom CA and SNI override
tonic-logs 10.0.0.5:443 --ca-cert ca.pem --server-name myservice.local

# mTLS
tonic-logs api.example.com:443 --client-cert client.pem --client-key client-key.pem

# Repeat to compare first-run vs steady-state
tonic-logs api.example.com:443 --repeat 5

# Pre-warm crypto provider to eliminate first-connection penalty
tonic-logs api.example.com:443 --warmup
```

### Options

Flag                  | Description
---                   | ---
`--ca-cert FILE`      | CA certificate PEM file for custom root of trust
`--client-cert FILE`  | Client certificate PEM (for mTLS, requires `--client-key`)
`--client-key FILE`   | Client private key PEM (for mTLS, requires `--client-cert`)
`--insecure`          | Skip TLS certificate verification
`--server-name NAME`  | Override SNI hostname (default: derived from target)
`--timeout SECS`      | Connection timeout in seconds (default: 10)
`--format pretty|json`| Output format (default: pretty)
`--warmup`            | Pre-warm crypto provider before connecting
`--repeat N`          | Run the connection N times (reuses TLS config after first)
`-v`, `-vv`, `-vvv`  | Increase tracing verbosity

## Output

```
  Connection Phases
  ────────────────────────────────────────
  DNS resolution           7 µs
  TCP connect              693 µs
  TLS handshake            58.13 ms
    ├─ Config build        102 µs
    ├─ Key generation      55.89 ms
    ├─ ClientHello send    43 µs
    ├─ Server processing   1.77 ms
    └─ Client finish       514 µs
  HTTP/2 negotiation       221 µs
  ────────────────────────────────────────
  Total                    59.74 ms
```

### TLS handshake sub-phases

Phase              | What it measures
---                | ---
Config build       | Building the `ClientConfig` (cert loading, root store, provider access)
Key generation     | `ClientConnection::new()` — ECDH ephemeral key pair generation
ClientHello send   | Writing the ClientHello message to the TCP socket
Server processing  | Network round-trip + server-side crypto (ServerHello through server Finished)
Client finish      | Client processes server response, derives keys, sends Finished

## aws-lc-rs first-call latency

This tool uses `rustls` with the `aws-lc-rs` crypto backend (AWS's fork of
BoringSSL). On the **first cryptographic operation** in a process, aws-lc-rs
performs one-time library initialization:

- FIPS power-on self-tests (POST)
- CPU feature detection (AES-NI, AVX2, etc.)
- RNG seeding

This initialization is lazy and silent — it happens inside the first call to
`ClientConnection::new()` and adds **~50-60ms** to the first TLS handshake.
Subsequent handshakes in the same process pay only ~130us for key generation.

You can observe this directly with `--repeat`:

```
Connection 1 of 3 (config built fresh)
  TLS handshake            58.22 ms
    ├─ Key generation      55.89 ms   <-- includes one-time init

Connection 2 of 3 (config reused)
  TLS handshake            2.10 ms
    ├─ Key generation      132 µs     <-- steady state
```

### Avoiding the penalty in your own services

If your service is latency-sensitive, pre-warm the crypto provider during
startup — before accepting traffic. aws-lc-rs exposes a public `init()`
function that triggers the library initialization explicitly:

```rust
// Call once during application startup (e.g. in main, before serving).
aws_lc_rs::init();
```

This requires `aws-lc-rs` as a direct dependency:

```toml
[dependencies]
aws-lc-rs = "1"
```

If you don't want a direct dependency on `aws-lc-rs`, you can achieve the same
effect through `rustls` by generating a throwaway key:

```rust
fn pre_warm_crypto() {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let _ = provider.kx_groups[0].start(); // X25519 key gen triggers init
}
```

Either approach moves the ~55ms cost to process startup where it won't affect
request latency.

### Why aws-lc-rs doesn't warn about this

The aws-lc-rs documentation says initialization "should generally not be
needed" because the library self-initializes on first use. However, it does not
document the ~55ms latency cost of that first use. There are no upstream issues
or warnings about this as of April 2026. If this matters for your workload,
consider filing an issue on [aws/aws-lc-rs](https://github.com/aws/aws-lc-rs)
requesting documentation of the first-call overhead.
