use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};

use crate::cli::Args;

pub fn build_tls_config(args: &Args) -> anyhow::Result<ClientConfig> {
    let builder = ClientConfig::builder();

    let config = if args.insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
    } else if let Some(ca_path) = &args.ca_cert {
        let root_store = load_root_store(ca_path)?;
        builder.with_root_certificates(root_store)
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(root_store)
    };

    let mut config =
        if let (Some(cert_path), Some(key_path)) = (&args.client_cert, &args.client_key) {
            let certs = load_certs(cert_path)?;
            let key = load_private_key(key_path)?;
            config.with_client_auth_cert(certs, key)?
        } else {
            config.with_no_client_auth()
        };

    // Prefer h2, fall back to http/1.1
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(config)
}

fn load_root_store(path: &Path) -> anyhow::Result<rustls::RootCertStore> {
    let pem =
        std::fs::read(path).with_context(|| format!("reading CA cert: {}", path.display()))?;
    let mut root_store = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut pem.as_slice()) {
        let cert = cert.context("parsing CA certificate PEM")?;
        root_store
            .add(cert)
            .context("adding CA certificate to root store")?;
    }
    Ok(root_store)
}

fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let pem =
        std::fs::read(path).with_context(|| format!("reading client cert: {}", path.display()))?;
    rustls_pemfile::certs(&mut pem.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .context("parsing client certificate PEM")
}

fn load_private_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let pem =
        std::fs::read(path).with_context(|| format!("reading client key: {}", path.display()))?;
    rustls_pemfile::private_key(&mut pem.as_slice())
        .context("parsing private key PEM")?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {}", path.display()))
}

/// Accepts any server certificate without verification.
/// Only used when --insecure is passed.
#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
