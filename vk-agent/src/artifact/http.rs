//! A plain HTTP/1.1 client of the guest's registry proxy: the proxy adds the job's
//! credential and any TLS, so the guest speaks neither. Connections are kept and reused, and a
//! request the proxy or registry could not take is sent again.

use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

/// How often a request is sent before its failure is reported.
pub(crate) const ATTEMPTS: u32 = 5;

/// The largest answer read whole: a listing, a probe's answer, an error.
const MAX_ANSWER: usize = 64 << 20;

/// The longest a connection may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// A request not sent again, as its caller no longer wanted it ([`Client::fetch_while`]).
#[derive(Debug)]
pub struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the request was no longer wanted")
    }
}

impl std::error::Error for Stopped {}

/// Whether `retry` sends a request again after an answer of `status`.
fn again_after(status: StatusCode, retry: Retry) -> bool {
    match retry {
        Retry::Always => matches!(
            status,
            StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
                | StatusCode::TOO_MANY_REQUESTS
        ),
        Retry::Refused => matches!(
            status,
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS
        ),
    }
}

/// When a request is sent again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retry {
    /// After any failure, and an answer saying to retry: for a request whose repetition
    /// changes nothing more than one did.
    Always,
    /// Only after an answer refusing it as not taken (503, 429): for a change that, sent
    /// again after a lost reply, could undo another writer's change or duplicate an operation.
    Refused,
}

/// A registry proxy at `http://<authority>`.
pub struct Client {
    authority: String,
    /// The path the registry's routes sit below, without a trailing `/`.
    root: String,
    /// Sent as `Authorization: Bearer`: only where the client talks to a registry directly, as
    /// tests do. The guest's proxy adds the job's own.
    pub(crate) bearer: Option<String>,
    /// A delegation's handle, sent with every request: what the client then writes to a
    /// space goes to that of the pipeline that created it, and what it publishes is that
    /// pipeline's in the roots the delegation names, its own job's elsewhere. What it uploads
    /// stays its own job's pipeline's until a batch puts it there.
    pub(crate) delegation: Option<String>,
    /// A handoff ticket, sent with every request: the job then reads and publishes what the
    /// ticket hands over.
    pub(crate) handoff: Option<String>,
    idle: Mutex<Vec<SendRequest<Full<Bytes>>>>,
}

/// A response with its full body, or an empty body if [`Client::fetch`] skipped it.
pub struct Answer {
    pub status: StatusCode,
    pub headers: hyper::HeaderMap,
    pub body: Bytes,
}

impl Answer {
    /// The body as JSON, `Null` when it is not.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_default()
    }

    /// What the registry said of a refusal: its first error's code and message, or the body.
    pub fn reason(&self) -> String {
        let json = self.json();
        let error = &json["errors"][0];
        match (error["code"].as_str(), error["message"].as_str()) {
            (Some(code), Some(message)) => format!("{message} ({code})"),
            _ => {
                let text = String::from_utf8_lossy(&self.body);
                let text = text.trim();
                match text.is_empty() {
                    true => self.status.to_string(),
                    false => format!("{} ({})", text, self.status),
                }
            }
        }
    }
}

impl Client {
    /// A client of `base`, `http://host[:port][/path]`.
    pub fn new(base: &str) -> Result<Client> {
        let Some(rest) = base.strip_prefix("http://") else {
            bail!("{base:?} is not an http:// URL: the guest's registry proxy speaks plain HTTP");
        };
        let (authority, root) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains(['@', '?', '#']) {
            bail!("{base:?} names no host");
        }
        Ok(Client {
            authority: authority.to_string(),
            root: root.to_string(),
            bearer: None,
            delegation: None,
            handoff: None,
            idle: Mutex::default(),
        })
    }

    /// A client of the same proxy, presenting `delegation` and `handoff` with every request.
    pub(crate) fn presenting(&self, delegation: Option<&str>, handoff: Option<&str>) -> Client {
        Client {
            authority: self.authority.clone(),
            root: self.root.clone(),
            bearer: self.bearer.clone(),
            delegation: delegation.map(str::to_string),
            handoff: handoff.map(str::to_string),
            idle: Mutex::default(),
        }
    }

    fn address(&self) -> String {
        match self.authority.rsplit_once(':') {
            Some((_, port)) if port.bytes().all(|b| b.is_ascii_digit()) => self.authority.clone(),
            _ => format!("{}:80", self.authority),
        }
    }

    async fn connection(&self) -> Result<SendRequest<Full<Bytes>>> {
        loop {
            let idle = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop();
            let Some(mut sender) = idle else { break };
            if sender.ready().await.is_ok() {
                return Ok(sender);
            }
        }
        let address = self.address();
        let stream =
            tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(&address))
                .await
                .with_context(|| format!("connecting to {address}: timed out"))?
                .with_context(|| format!("connecting to {address}"))?;
        let _ = stream.set_nodelay(true);
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .context("opening an HTTP connection")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    fn release(&self, sender: SendRequest<Full<Bytes>>) {
        if !sender.is_closed() {
            self.idle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(sender);
        }
    }

    fn request(
        &self,
        method: &Method,
        path: &str,
        content_type: Option<&str>,
        if_match: Option<&str>,
        body: &Bytes,
    ) -> Result<Request<Full<Bytes>>> {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(format!("{}{path}", self.root))
            .header(hyper::header::HOST, &self.authority);
        if let Some(ct) = content_type {
            b = b.header(hyper::header::CONTENT_TYPE, ct);
        }
        if let Some(record) = if_match {
            b = b.header(hyper::header::IF_MATCH, format!("\"{record}\""));
        }
        if let Some(handle) = &self.delegation {
            b = b.header(super::DELEGATION_HEADER, handle);
        }
        if let Some(ticket) = &self.handoff {
            b = b.header(super::HANDOFF_HEADER, ticket);
        }
        if let Some(token) = &self.bearer {
            b = b.header(hyper::header::AUTHORIZATION, format!("Bearer {token}"));
        }
        // Said outright: hyper leaves out the length of a body of none.
        if body.is_empty() && matches!(*method, Method::POST | Method::PUT) {
            b = b.header(hyper::header::CONTENT_LENGTH, 0);
        }
        Ok(b.body(Full::new(body.clone()))?)
    }

    /// Send `method` `path` (below the base) with `body`, and its response, its body still to
    /// read; sent again, after a pause, as `retry` allows: under [`Retry::Always`] on a
    /// connection failure or an answer saying to retry (502, 503, 504, 429).
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        body: Bytes,
        retry: Retry,
    ) -> Result<(Response<Incoming>, SendRequest<Full<Bytes>>)> {
        self.send_if(method, path, content_type, None, body, retry, &|| true)
            .await
    }

    /// [`Client::send`], with `If-Match: "<if_match>"` when given, each attempt made only
    /// while `go` holds.
    #[allow(clippy::too_many_arguments)]
    async fn send_if(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        if_match: Option<&str>,
        body: Bytes,
        retry: Retry,
        go: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<(Response<Incoming>, SendRequest<Full<Bytes>>)> {
        let mut attempt = 0;
        loop {
            if !go() {
                return Err(anyhow::Error::new(Stopped));
            }
            attempt += 1;
            let sent = async {
                let mut sender = self.connection().await?;
                // Unwanted while it waited for a connection: not sent at all.
                if !go() {
                    self.release(sender);
                    return Err(anyhow::Error::new(Stopped));
                }
                let req = self.request(&method, path, content_type, if_match, &body)?;
                let resp = sender
                    .send_request(req)
                    .await
                    .with_context(|| format!("{method} {path}"))?;
                anyhow::Ok((resp, sender))
            }
            .await;
            let again = match &sent {
                Err(e) if e.is::<Stopped>() => false,
                Err(_) => retry == Retry::Always,
                Ok((resp, _)) => again_after(resp.status(), retry),
            };
            if !again || attempt >= ATTEMPTS {
                return sent;
            }
            tokio::time::sleep(Duration::from_millis(500) * attempt).await;
        }
    }

    /// [`Client::send`], its response's body read whole, up to 64 MiB, and read again under
    /// [`Retry::Always`] when it breaks off.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        body: Bytes,
        retry: Retry,
    ) -> Result<Answer> {
        self.fetch(method, path, content_type, None, body, retry, |_, _| true)
            .await
    }

    /// Like [`Client::call`], with `If-Match: "<if_match>"` when given.
    /// If `keep` rejects the response, return only its status and headers.
    /// This avoids buffering a file when the caller expects a listing.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        if_match: Option<&str>,
        body: Bytes,
        retry: Retry,
        keep: impl Fn(StatusCode, &hyper::HeaderMap) -> bool,
    ) -> Result<Answer> {
        let go = || true;
        let a = (method, path, content_type, if_match, body, retry);
        self.fetch_inner(a, keep, &go, false).await
    }

    /// [`Client::fetch`], each attempt made only while `go` holds: once it does not, the
    /// error is [`Stopped`]. An answer whose body breaks off is read again only if it was a
    /// success or one `retry` sends again after: a refusal keeps its status, without its body.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_while(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        if_match: Option<&str>,
        body: Bytes,
        retry: Retry,
        keep: impl Fn(StatusCode, &hyper::HeaderMap) -> bool,
        go: &(dyn Fn() -> bool + Send + Sync),
    ) -> Result<Answer> {
        let a = (method, path, content_type, if_match, body, retry);
        self.fetch_inner(a, keep, go, true).await
    }

    /// [`Client::fetch_while`], a refusal whose body breaks off kept only if `refusals`.
    async fn fetch_inner(
        &self,
        (method, path, content_type, if_match, body, retry): (
            Method,
            &str,
            Option<&str>,
            Option<&str>,
            Bytes,
            Retry,
        ),
        keep: impl Fn(StatusCode, &hyper::HeaderMap) -> bool,
        go: &(dyn Fn() -> bool + Send + Sync),
        refusals: bool,
    ) -> Result<Answer> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let (resp, sender) = self
                .send_if(
                    method.clone(),
                    path,
                    content_type,
                    if_match,
                    body.clone(),
                    retry,
                    go,
                )
                .await?;
            let (parts, incoming) = resp.into_parts();
            if !keep(parts.status, &parts.headers) {
                return Ok(Answer {
                    status: parts.status,
                    headers: parts.headers,
                    body: Bytes::new(),
                });
            }
            match http_body_util::Limited::new(incoming, MAX_ANSWER)
                .collect()
                .await
            {
                Ok(b) => {
                    self.release(sender);
                    return Ok(Answer {
                        status: parts.status,
                        headers: parts.headers,
                        body: b.to_bytes(),
                    });
                }
                Err(e) if e.is::<http_body_util::LengthLimitError>() => {
                    bail!("the answer to {method} {path} is larger than {MAX_ANSWER} bytes");
                }
                // A refusal stands, whatever became of the reasons it gave.
                Err(_)
                    if refusals
                        && !parts.status.is_success()
                        && !again_after(parts.status, retry) =>
                {
                    return Ok(Answer {
                        status: parts.status,
                        headers: parts.headers,
                        body: Bytes::new(),
                    });
                }
                Err(e) if attempt >= ATTEMPTS || retry == Retry::Refused => {
                    return Err(anyhow::anyhow!(e))
                        .with_context(|| format!("reading the answer to {method} {path}"));
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(500) * attempt).await,
            }
        }
    }

    /// `POST` of `value` as JSON, sent again as `retry` allows.
    pub async fn post_json(
        &self,
        path: &str,
        value: &serde_json::Value,
        retry: Retry,
    ) -> Result<Answer> {
        self.post_json_if(path, value, None, retry).await
    }

    /// [`Client::post_json`], with `If-Match: "<if_match>"` when given.
    pub async fn post_json_if(
        &self,
        path: &str,
        value: &serde_json::Value,
        if_match: Option<&str>,
        retry: Retry,
    ) -> Result<Answer> {
        let body = Bytes::from(serde_json::to_vec(value)?);
        let json = Some("application/json");
        self.fetch(Method::POST, path, json, if_match, body, retry, |_, _| true)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A server answering every request it is sent with `answer`, then closing; the number of
    /// requests it was sent.
    async fn answering(answer: &'static [u8]) -> (Client, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&seen);
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).await.unwrap() == 1 {
                    head.push(b[0]);
                }
                counted.fetch_add(1, SeqCst);
                let _ = s.write_all(answer).await;
            }
        });
        (Client::new(&url).unwrap(), seen)
    }

    /// A refusal whose body breaks off is not sent again by [`Client::fetch_while`]: its
    /// status stands. [`Client::call`] reads it again, for the reasons it gives.
    #[tokio::test]
    async fn a_refusal_cut_short_keeps_its_status() {
        let (c, seen) =
            answering(b"HTTP/1.1 507 Insufficient Storage\r\ncontent-length: 100\r\n\r\nQUO").await;
        let go = || true;
        let a = c
            .fetch_while(
                Method::GET,
                "/x",
                None,
                None,
                Bytes::new(),
                Retry::Always,
                |_, _| true,
                &go,
            )
            .await
            .unwrap();
        assert_eq!(
            (a.status, seen.load(SeqCst)),
            (StatusCode::INSUFFICIENT_STORAGE, 1)
        );
        let (c, seen) = answering(b"HTTP/1.1 409 Conflict\r\ncontent-length: 100\r\n\r\n{").await;
        assert!(
            c.call(Method::GET, "/x", None, Bytes::new(), Retry::Always)
                .await
                .is_err()
        );
        assert_eq!(seen.load(SeqCst), ATTEMPTS as usize);
    }

    /// A request no longer wanted is not sent again.
    #[tokio::test]
    async fn a_request_no_longer_wanted_is_not_sent_again() {
        let (c, seen) = answering(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n").await;
        let counted = Arc::clone(&seen);
        let go = move || counted.load(SeqCst) < 2;
        let Err(e) = c
            .fetch_while(
                Method::GET,
                "/x",
                None,
                None,
                Bytes::new(),
                Retry::Always,
                |_, _| true,
                &go,
            )
            .await
        else {
            panic!("sent again");
        };
        assert!(e.is::<Stopped>(), "{e:#}");
        assert_eq!(seen.load(SeqCst), 2);
        // Unwanted once it has its connection: not sent at all.
        let (c, seen) = answering(b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n").await;
        let asked = AtomicUsize::new(0);
        let go = move || asked.fetch_add(1, SeqCst) == 0;
        let Err(e) = c
            .fetch_while(
                Method::GET,
                "/x",
                None,
                None,
                Bytes::new(),
                Retry::Always,
                |_, _| true,
                &go,
            )
            .await
        else {
            panic!("sent");
        };
        assert!(e.is::<Stopped>(), "{e:#}");
        assert_eq!(seen.load(SeqCst), 0);
    }

    #[test]
    fn a_base_is_a_plain_http_url() {
        let c = Client::new("http://registry.vk").unwrap();
        assert_eq!((c.authority.as_str(), c.root.as_str()), ("registry.vk", ""));
        assert_eq!(c.address(), "registry.vk:80");
        let c = Client::new("http://127.0.0.1:5000/reg/").unwrap();
        assert_eq!(
            (c.address().as_str(), c.root.as_str()),
            ("127.0.0.1:5000", "/reg")
        );
        for bad in [
            "https://registry.vk",
            "registry.vk",
            "http://",
            "http://u@h",
        ] {
            assert!(Client::new(bad).is_err(), "{bad}");
        }
    }
}
