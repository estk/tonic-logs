use anyhow::Context;
use serde::Serialize;
use tokio_rustls::client::TlsStream;

use crate::cert::{self, CertInfo};

#[derive(Debug, Clone, Serialize)]
pub struct TlsInfo {
    pub protocol_version: String,
    pub cipher_suite: String,
    pub alpn_protocol: Option<String>,
    pub peer_certificates: Vec<CertInfo>,
}

pub fn inspect_tls<IO>(tls_stream: &TlsStream<IO>) -> anyhow::Result<TlsInfo> {
    let (_, conn) = tls_stream.get_ref();

    let protocol_version = conn
        .protocol_version()
        .map(format_protocol_version)
        .unwrap_or_else(|| "unknown".into());

    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "unknown".into());

    let alpn_protocol = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());

    let peer_certificates = conn
        .peer_certificates()
        .map(|certs| {
            certs
                .iter()
                .map(|c| cert::parse_cert(c))
                .collect::<anyhow::Result<Vec<_>>>()
        })
        .transpose()
        .context("parsing peer certificates")?
        .unwrap_or_default();

    Ok(TlsInfo {
        protocol_version,
        cipher_suite,
        alpn_protocol,
        peer_certificates,
    })
}

fn format_protocol_version(v: rustls::ProtocolVersion) -> String {
    match v {
        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".into(),
        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".into(),
        other => format!("{other:?}"),
    }
}
