//! `vk-testkit fake-gitlab <port>` serves the relay's GitLab API over plain HTTP at
//! `127.0.0.1:<port>` until killed. `POST /api/v4/runners/verify` returns 403 for the
//! `glrt-refused` token and runner ID 7 otherwise. `POST /api/v4/jobs/request` returns
//! 204 (no job). Other routes return 404. Each request uses a separate connection.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};

use anyhow::{Context, Result};

const REFUSED: &str = "glrt-refused";

/// Maximum request body size to read, in bytes.
const MAX_BODY: usize = 1 << 20;

pub fn run(port: u16) -> Result<u8> {
    let listener =
        TcpListener::bind(("127.0.0.1", port)).with_context(|| format!("binding port {port}"))?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        std::thread::spawn(move || {
            // A disconnected client only ends its own request.
            let _ = serve(stream);
        });
    }
    Ok(0)
}

fn serve(stream: TcpStream) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let mut length = 0usize;
    let mut token = String::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = value.parse().unwrap_or(0),
                "runner-token" => token = value.to_owned(),
                _ => {}
            }
        }
    }
    let mut body = vec![0; length.min(MAX_BODY)];
    reader.read_exact(&mut body)?;
    let (status, reply) = match (method, path) {
        ("POST", "/api/v4/runners/verify") if token == REFUSED => ("403 Forbidden", ""),
        ("POST", "/api/v4/runners/verify") => ("200 OK", r#"{"id":7,"token_expires_at":null}"#),
        ("POST", "/api/v4/jobs/request") => ("204 No Content", ""),
        _ => ("404 Not Found", ""),
    };
    let mut stream = stream;
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{reply}",
        reply.len()
    )?;
    stream.flush()?;
    Ok(())
}
