//! Bounded, zero-unsafe HTTP/1.1 parser, strict security response headers, and
//! constant-time token comparison for the local Aegis EDR web console.

use std::collections::HashMap;
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum allowed HTTP request header section size (16 KiB).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;

/// Maximum allowed HTTP request body size (1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Per-connection read timeout to mitigate slowloris connections.
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Strict Content Security Policy forbidding inline scripts, external origins, and framing.
pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'";

/// Parsed HTTP/1.1 request received by [`crate::UiServer`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Uppercase HTTP verb (`GET`, `POST`, `DELETE`, etc.).
    pub method: String,
    /// Decoded request path without query string (e.g., `/api/scan`).
    pub path: String,
    /// Decoded query string key-value pairs.
    pub query: HashMap<String, String>,
    /// Lowercase HTTP header map.
    pub headers: HashMap<String, String>,
    /// Bounded request body bytes.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Returns a header value using case-insensitive lookup.
    ///
    /// Complexity: $O(1)$ average hash lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Returns a query parameter value if present.
    ///
    /// Complexity: $O(1)$ average hash lookup.
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query.get(key).map(String::as_str)
    }
}

/// Structured HTTP/1.1 response carrying hardened browser security headers.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// Numeric HTTP status code (e.g., `200`, `400`, `403`, `404`, `500`).
    pub status: u16,
    /// Standard HTTP reason phrase.
    pub reason: &'static str,
    /// MIME `Content-Type` header value.
    pub content_type: &'static str,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Builds a `200 OK` JSON response from any [`Serialize`] value.
    ///
    /// Complexity: $O(|value|)$ serialization time.
    pub fn ok_json<T: Serialize>(value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self {
                status: 200,
                reason: "OK",
                content_type: "application/json; charset=utf-8",
                body,
            },
            Err(err) => Self::error_json(
                500,
                "Internal Server Error",
                &format!("serialization failed: {err}"),
            ),
        }
    }

    /// Builds a `200 OK` HTML response.
    ///
    /// Complexity: $O(|html|)$ space.
    pub fn ok_html(html: String) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: html.into_bytes(),
        }
    }

    /// Builds a `200 OK` static text asset response (`text/css` or `application/javascript`).
    ///
    /// Complexity: $O(|content|)$ space.
    pub fn ok_asset(content_type: &'static str, content: &'static str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type,
            body: content.as_bytes().to_vec(),
        }
    }

    /// Builds a JSON error response `{ "error": "<message>" }` with the given HTTP status.
    ///
    /// Complexity: $O(|message|)$ time and space.
    pub fn error_json(status: u16, reason: &'static str, message: &str) -> Self {
        let payload = serde_json::json!({ "error": message });
        let body =
            serde_json::to_vec(&payload).unwrap_or_else(|_| b"{\"error\":\"error\"}".to_vec());
        Self {
            status,
            reason,
            content_type: "application/json; charset=utf-8",
            body,
        }
    }

    /// Serializes this response into HTTP/1.1 wire bytes with hardened security headers.
    ///
    /// Complexity: $O(|body|)$ time and space.
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let header = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Content-Security-Policy: {STRICT_CSP}\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: DENY\r\n\
             Referrer-Policy: no-referrer\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len(),
        );
        let mut out = Vec::with_capacity(header.len() + self.body.len());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

/// Errors encountered while reading or parsing an inbound HTTP/1.1 request.
#[derive(Debug)]
pub enum ParseRequestError {
    /// Client closed connection before sending a request line.
    Closed,
    /// Malformed HTTP syntax.
    BadRequest(String),
    /// Request headers or body exceeded configured safety ceilings.
    PayloadTooLarge(String),
}

/// Reads and parses a single bounded HTTP/1.1 request from `stream`.
///
/// Enforces [`MAX_HEADER_BYTES`], [`MAX_BODY_BYTES`], and [`READ_TIMEOUT`] without panicking.
///
/// Complexity: $O(|headers| + |body|)$ time and bounded memory.
pub async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ParseRequestError> {
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&raw) {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(ParseRequestError::PayloadTooLarge(
                "HTTP request headers exceed 16 KiB limit".to_string(),
            ));
        }

        let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| ParseRequestError::BadRequest("request read timeout".to_string()))?
            .map_err(|err| ParseRequestError::BadRequest(err.to_string()))?;

        if n == 0 {
            if raw.is_empty() {
                return Err(ParseRequestError::Closed);
            }
            return Err(ParseRequestError::BadRequest(
                "incomplete HTTP headers".to_string(),
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| ParseRequestError::BadRequest("non-UTF-8 HTTP headers".to_string()))?;

    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| ParseRequestError::BadRequest("missing HTTP request line".to_string()))?;

    let mut req_parts = request_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| ParseRequestError::BadRequest("missing HTTP method".to_string()))?
        .to_ascii_uppercase();
    let raw_target = req_parts
        .next()
        .ok_or_else(|| ParseRequestError::BadRequest("missing HTTP request target".to_string()))?;

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
        }
    }

    let content_length = match headers.get("content-length") {
        Some(raw_len) => {
            let parsed = raw_len.parse::<usize>().map_err(|_| {
                ParseRequestError::BadRequest("invalid Content-Length header".to_string())
            })?;
            if parsed > MAX_BODY_BYTES {
                return Err(ParseRequestError::PayloadTooLarge(format!(
                    "request body ({parsed} bytes) exceeds 1 MiB safety limit"
                )));
            }
            parsed
        }
        None => 0,
    };

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if raw.len() > body_start {
        let already = &raw[body_start..];
        let take_len = already.len().min(content_length);
        body.extend_from_slice(&already[..take_len]);
    }

    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut chunk[..to_read]))
            .await
            .map_err(|_| ParseRequestError::BadRequest("request body read timeout".to_string()))?
            .map_err(|err| ParseRequestError::BadRequest(err.to_string()))?;
        if n == 0 {
            return Err(ParseRequestError::BadRequest(
                "truncated HTTP request body".to_string(),
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    let (path_raw, query_raw) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    let path = percent_decode(path_raw);
    let mut query = HashMap::new();
    if let Some(qstr) = query_raw {
        for pair in qstr.split('&') {
            if pair.is_empty() {
                continue;
            }
            match pair.split_once('=') {
                Some((k, v)) => {
                    query.insert(percent_decode(k), percent_decode(v));
                }
                None => {
                    query.insert(percent_decode(pair), String::new());
                }
            }
        }
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

/// Writes an [`HttpResponse`] to `stream` and flushes cleanly.
///
/// Complexity: $O(|response|)$ I/O time.
pub async fn write_http_response(
    stream: &mut TcpStream,
    response: &HttpResponse,
) -> std::io::Result<()> {
    let wire = response.to_wire_bytes();
    stream.write_all(&wire).await?;
    stream.flush().await
}

/// Compares two byte slices in constant time with respect to their contents (when lengths match)
/// to prevent timing side-channels when validating `X-Aegis-Token`.
///
/// Complexity: $O(|a|)$ time and $O(1)$ space.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Decodes percent-encoded URL components (`%XX` and `+` -> space) without panicking on invalid sequences.
///
/// Complexity: $O(|raw|)$ time and space.
pub fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_and_percent_decode_work() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"short", b"longer"));

        assert_eq!(
            percent_decode("/api/quarantine/abc%20123"),
            "/api/quarantine/abc 123"
        );
        assert_eq!(percent_decode("hello+world%2Ftest"), "hello world/test");
        assert_eq!(percent_decode("broken%ZZescape"), "broken%ZZescape");
    }

    #[test]
    fn response_includes_hardened_security_headers() {
        let resp = HttpResponse::ok_json(&serde_json::json!({ "ok": true }));
        let text = String::from_utf8_lossy(&resp.to_wire_bytes()).into_owned();
        assert!(text.contains("Content-Security-Policy: default-src 'self'; script-src 'self'"));
        assert!(text.contains("X-Frame-Options: DENY"));
        assert!(text.contains("X-Content-Type-Options: nosniff"));
        assert!(text.contains("Cache-Control: no-store"));
    }
}
