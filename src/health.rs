//! Minimal HTTP server for liveness and readiness probes, and Prometheus metrics.
//!
//! - `GET /healthz` → 200 OK (liveness)
//! - `GET /readyz`  → 200 OK (readiness)
//! - `GET /metrics` → Prometheus metrics (see `metrics.rs`)
//!
//! Listens on `HEALTH_PORT` (default 8081). No vault data is ever exposed.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::net::TcpListener;
use tracing::info;

use crate::metrics::Metrics;

/// How long a client may take to send its request and read the response.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

/// How much of a request is read. Anyone who can reach the port can send one.
const MAX_REQUEST_BYTES: u64 = 16 * 1024;

pub const DEFAULT_PORT: u16 = 8081;

/// Listen on all interfaces.
pub async fn bind(port: u16) -> anyhow::Result<TcpListener> {
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| anyhow::anyhow!("health server cannot listen on {addr}: {e}"))?;
    info!(%addr, "health server listening");
    Ok(listener)
}

/// Run the health probe server until the process exits or the task is cancelled.
pub async fn serve(listener: TcpListener, metrics: Arc<Metrics>) {
    loop {
        match listener.accept().await {
            Ok((mut stream, _peer)) => {
                let metrics = metrics.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        CONNECTION_TIMEOUT,
                        handle_connection(&mut stream, &metrics),
                    )
                    .await;
                });
            }
            Err(e) => {
                tracing::warn!(err = %e, "health server accept error");
                // Such as too many open files; don't spin until it clears up.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle_connection(stream: &mut tokio::net::TcpStream, metrics: &Metrics) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let (reader, mut writer) = stream.split();
    let mut buf_reader = BufReader::new(reader.take(MAX_REQUEST_BYTES));
    let mut request_line = String::new();

    if buf_reader.read_line(&mut request_line).await.is_err() {
        return;
    }

    // Drain remaining headers to avoid broken-pipe resets.
    let mut line = String::new();
    loop {
        line.clear();
        match buf_reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            _ => {}
        }
    }

    let (status, content_type, body) = match request_path(&request_line) {
        "/healthz" | "/readyz" => ("200 OK", "text/plain", "OK".to_string()),
        "/metrics" => ("200 OK", "text/plain; version=0.0.4", metrics.render()),
        _ => ("404 Not Found", "text/plain", "Not Found".to_string()),
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: {content_type}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );

    let _ = writer.write_all(response.as_bytes()).await;
}

/// The path of an HTTP request line, without the query string.
fn request_path(request_line: &str) -> &str {
    let target = request_line.split_whitespace().nth(1).unwrap_or("/");
    target.split_once('?').map_or(target, |(path, _)| path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_path_ignores_the_query_string() {
        for (line, path) in [
            ("GET /metrics HTTP/1.1\r\n", "/metrics"),
            ("GET /metrics?a=1&b=/x?y HTTP/1.1\r\n", "/metrics"),
            ("GET /healthz? HTTP/1.1\r\n", "/healthz"),
            ("GET /other HTTP/1.1\r\n", "/other"),
            ("", "/"),
        ] {
            assert_eq!(request_path(line), path, "{line:?}");
        }
    }
}
