use std::io::Write;

use crate::connect::ConnectionResult;
use owo_colors::OwoColorize;

pub fn render_pretty(
    result: &ConnectionResult,
    w: &mut impl Write,
    insecure: bool,
) -> anyhow::Result<()> {
    writeln!(w)?;

    if insecure {
        writeln!(
            w,
            "  {}",
            "WARNING: TLS certificate verification disabled (--insecure)"
                .bold()
                .red()
        )?;
        writeln!(w)?;
    }

    writeln!(w, "  Target:    {}", result.target)?;
    writeln!(w, "  Resolved:  {}", result.resolved_addr)?;
    writeln!(w)?;

    // Connection phases
    writeln!(w, "  {}", "Connection Phases".bold())?;
    writeln!(w, "  {}", "─".repeat(40).dimmed())?;

    write_phase(w, "DNS resolution", result.timings.dns_us)?;
    write_phase(w, "TCP connect", result.timings.tcp_us)?;
    write_phase(w, "TLS handshake", result.timings.tls_us)?;
    if let Some(sub) = &result.timings.tls_sub_phases {
        write_sub_phase(w, "├─ Config build", sub.config_build_us)?;
        write_sub_phase(w, "├─ Key generation", sub.key_generation_us)?;
        write_sub_phase(w, "├─ ClientHello send", sub.client_hello_send_us)?;
        write_sub_phase(w, "├─ Server processing", sub.server_flight_us)?;
        write_sub_phase(w, "└─ Client finish", sub.client_finish_us)?;
    }

    if let Some(h2_us) = result.timings.h2_us {
        if result.h2_negotiated {
            write_phase(w, "HTTP/2 negotiation", h2_us)?;
        } else {
            writeln!(
                w,
                "  {:<24} {}",
                "HTTP/2 negotiation",
                "FAILED".bold().red()
            )?;
        }
    }

    writeln!(w, "  {}", "─".repeat(40).dimmed())?;
    write_phase(w, "Total", result.timings.total_us)?;
    writeln!(w)?;

    // TLS details
    writeln!(w, "  {}", "TLS Details".bold())?;
    writeln!(w, "  {}", "─".repeat(40).dimmed())?;
    writeln!(
        w,
        "  Protocol:    {}",
        color_protocol(&result.tls_info.protocol_version)
    )?;
    writeln!(w, "  Cipher:      {}", result.tls_info.cipher_suite)?;
    writeln!(
        w,
        "  ALPN:        {}",
        result.tls_info.alpn_protocol.as_deref().unwrap_or("none")
    )?;
    writeln!(w)?;

    // Certificate chain
    let certs = &result.tls_info.peer_certificates;
    if certs.is_empty() {
        writeln!(w, "  {}", "No peer certificates".yellow())?;
    } else {
        writeln!(
            w,
            "  {} ({} certificate{})",
            "Certificate Chain".bold(),
            certs.len(),
            if certs.len() == 1 { "" } else { "s" }
        )?;
        writeln!(w, "  {}", "─".repeat(40).dimmed())?;

        for (i, cert) in certs.iter().enumerate() {
            let label = if i == 0 {
                "Leaf"
            } else if cert.is_ca {
                "CA"
            } else {
                "Intermediate"
            };
            writeln!(w, "  [{}] {}", i, label.bold())?;
            writeln!(w, "      Subject:  {}", cert.subject)?;
            writeln!(w, "      Issuer:   {}", cert.issuer)?;
            writeln!(
                w,
                "      Valid:    {} to {}",
                cert.not_before, cert.not_after
            )?;
            writeln!(w, "      Serial:   {}", cert.serial)?;
            if i < certs.len() - 1 {
                writeln!(w)?;
            }
        }
    }

    if let Some(err) = &result.h2_error {
        writeln!(w)?;
        writeln!(w, "  {} {}", "HTTP/2 error:".bold().red(), err)?;
    }

    writeln!(w)?;
    Ok(())
}

pub fn render_repeat_header(w: &mut impl Write, iteration: u32, total: u32) -> anyhow::Result<()> {
    writeln!(w)?;
    writeln!(
        w,
        "  {} {}",
        format!("Connection {iteration} of {total}").bold().cyan(),
        if iteration == 1 {
            "(config built fresh)".dimmed().to_string()
        } else {
            "(config reused)".dimmed().to_string()
        }
    )?;
    Ok(())
}

pub fn render_json(result: &ConnectionResult, w: &mut impl Write) -> anyhow::Result<()> {
    serde_json::to_writer_pretty(&mut *w, result)?;
    writeln!(w)?;
    Ok(())
}

fn write_phase(w: &mut impl Write, label: &str, us: u64) -> anyhow::Result<()> {
    let formatted = format_duration_us(us);
    let colored = color_duration(&formatted, us);
    writeln!(w, "  {:<24} {}", label, colored)?;
    Ok(())
}

fn format_duration_us(us: u64) -> String {
    if us < 1_000 {
        format!("{us} \u{00B5}s")
    } else if us < 1_000_000 {
        format!("{:.2} ms", us as f64 / 1_000.0)
    } else {
        format!("{:.2} s", us as f64 / 1_000_000.0)
    }
}

fn color_duration(formatted: &str, us: u64) -> String {
    let ms = us / 1_000;
    if ms < 100 {
        format!("{}", formatted.green())
    } else if ms < 500 {
        format!("{}", formatted.yellow())
    } else {
        format!("{}", formatted.red())
    }
}

fn write_sub_phase(w: &mut impl Write, label: &str, us: u64) -> anyhow::Result<()> {
    let formatted = format_duration_us(us);
    let colored = color_duration(&formatted, us);
    writeln!(w, "    {:<22} {}", label, colored)?;
    Ok(())
}

fn color_protocol(version: &str) -> String {
    if version.contains("1.3") || version.contains("TLS13") {
        format!("{}", version.green())
    } else if version.contains("1.2") || version.contains("TLS12") {
        format!("{}", version.yellow())
    } else {
        format!("{}", version.red())
    }
}
