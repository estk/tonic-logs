use rustls::pki_types::CertificateDer;
use serde::Serialize;
use x509_parser::prelude::*;

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub serial: String,
    pub is_ca: bool,
}

pub fn parse_cert(der: &CertificateDer<'_>) -> anyhow::Result<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der.as_ref())
        .map_err(|e| anyhow::anyhow!("failed to parse certificate: {e}"))?;

    Ok(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: format_asn1_time(&cert.validity().not_before),
        not_after: format_asn1_time(&cert.validity().not_after),
        serial: cert.raw_serial_as_string(),
        is_ca: cert.is_ca(),
    })
}

fn format_asn1_time(time: &ASN1Time) -> String {
    // ASN1Time implements Display with a reasonable format
    format!("{time}")
}
