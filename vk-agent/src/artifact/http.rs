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
        self.send_if(method, path, content_type, None, body, retry)
            .await
    }

    /// [`Client::send`], with `If-Match: "<if_match>"` when given.
    async fn send_if(
        &self,
        method: Method,
        path: &str,
        content_type: Option<&str>,
        if_match: Option<&str>,
        body: Bytes,
        retry: Retry,
    ) -> Result<(Response<Incoming>, SendRequest<Full<Bytes>>)> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            let sent = async {
                let mut sender = self.connection().await?;
                let req = self.request(&method, path, content_type, if_match, &body)?;
                let resp = sender
                    .send_request(req)
                    .await
                    .with_context(|| format!("{method} {path}"))?;
                anyhow::Ok((resp, sender))
            }
            .await;
            let again = match (&sent, retry) {
                (Err(_), Retry::Always) => true,
                (Err(_), Retry::Refused) => false,
                (Ok((resp, _)), Retry::Always) => matches!(
                    resp.status(),
                    StatusCode::BAD_GATEWAY
                        | StatusCode::SERVICE_UNAVAILABLE
                        | StatusCode::GATEWAY_TIMEOUT
                        | StatusCode::TOO_MANY_REQUESTS
                ),
                (Ok((resp, _)), Retry::Refused) => matches!(
                    resp.status(),
                    StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS
                ),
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
