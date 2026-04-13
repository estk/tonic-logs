use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct IoEvent {
    pub timestamp: Instant,
    pub direction: IoDirection,
}

#[derive(Debug, Clone, Copy)]
pub enum IoDirection {
    Read,
    Write,
}

/// Wraps a TcpStream and records timestamps for each read/write,
/// allowing TLS handshake sub-phase timing analysis.
pub struct TimedStream {
    inner: TcpStream,
    pub events: Vec<IoEvent>,
    /// Timestamp of the first poll_write or poll_read call. The gap between
    /// TimedStream creation and this instant is spent inside
    /// rustls::ClientConnection::new() (ECDH key gen, crypto init).
    pub first_poll_at: Option<Instant>,
}

impl TimedStream {
    pub fn new(inner: TcpStream) -> Self {
        Self {
            inner,
            events: Vec::new(),
            first_poll_at: None,
        }
    }

    fn record_first_poll(&mut self) {
        if self.first_poll_at.is_none() {
            self.first_poll_at = Some(Instant::now());
        }
    }
}

impl AsyncRead for TimedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.record_first_poll();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let bytes = buf.filled().len() - before;
            if bytes > 0 {
                this.events.push(IoEvent {
                    timestamp: Instant::now(),
                    direction: IoDirection::Read,
                });
            }
        }
        result
    }
}

impl AsyncWrite for TimedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.record_first_poll();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(bytes)) = &result
            && *bytes > 0
        {
            this.events.push(IoEvent {
                timestamp: Instant::now(),
                direction: IoDirection::Write,
            });
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
