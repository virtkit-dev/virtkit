//! Docker's Image Manifest V2, Schema 1 predates 2016. Docker Hub serves some old tags,
//! including `mysql:5.7.12`, only in its signed form. oci-client rejects schema 1. Its
//! digest check hashes the response bytes, but `Docker-Content-Digest` covers the payload
//! without the JWS signatures.
//!
//! Schema 1 stores v1 image JSON in `history`, newest first, with no separate config blob.
//! As in Docker's schema 1 reader, the payload covered by the digest supplies the image.
//! The newest entry supplies `config`. Layers are applied oldest first, and oci-client
//! fetches each layer and verifies its `blobSum`.

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use oci_client::Reference;
use oci_client::RegistryOperation;
use oci_client::errors::{DigestError, OciDistributionError};
use oci_client::manifest::{IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE, OciDescriptor};
use sha2::{Digest as _, Sha256};

use super::Creds;

/// The signed schema 1 media type served by Docker Hub for `mysql:5.7.12`.
const SIGNED_MEDIA_TYPE: &str = "application/vnd.docker.distribution.manifest.v1+prettyjws";
const MEDIA_TYPE: &str = "application/vnd.docker.distribution.manifest.v1+json";

/// The gzipped empty tar Docker 1.x pushed for every metadata-only step (`ENV`, `CMD`, …):
/// a layer that adds nothing, so it is not fetched.
const EMPTY_LAYER: &str = "sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4";

/// Schema 1 embeds v1 image JSON in each history entry. A 100-layer manifest can reach
/// a few hundred KiB. This limit bounds the response body buffered during the refetch.
const MAX_MANIFEST: usize = 4 << 20;

/// A schema 1 image as a pull reads it.
#[derive(Debug)]
pub(super) struct Image {
    /// The `blobSum`s of the layers to apply, oldest first: no throwaway or empty layer.
    pub(super) layers: Vec<String>,
    /// [`super::pull_config`] caches the newest v1 image's config and metadata, including
    /// `architecture`, `os` and `created` when available, with the reconstructed `history`.
    /// It reads only `config` to populate `ImageConfig`. Schema 1 supplies no uncompressed
    /// layer digests to build a `rootfs`.
    pub(super) config: String,
}

/// A schema 1 image and the connection that read it, which sizes its layers.
pub(super) struct Pulled {
    pub(super) image: Image,
    pub(super) direct: Direct,
}

/// Refetch a possible schema 1 manifest because oci-client discards the refused body.
/// The extra manifest `GET` can count against Docker Hub's anonymous pull limit. Bearer
/// challenges also require another token request. Other refusals and non-schema-1
/// manifests keep the original error. A failed refetch adds context to that error.
pub(super) async fn fallback(
    client: &oci_client::Client,
    creds: &Creds,
    reference: &Reference,
    refusal: OciDistributionError,
) -> Result<Pulled> {
    if !refused(&refusal) {
        return Err(refusal.into());
    }
    match pull(client, creds, reference).await {
        Ok(Some(pulled)) => Ok(pulled),
        Ok(None) => Err(refusal.into()),
        Err(e) => Err(anyhow::Error::from(refusal)
            .context(format!("falling back to a schema 1 manifest: {e:#}"))),
    }
}

/// oci-client checks the response bytes before the schema version. A signed manifest
/// with a payload digest fails that check. Without a digest, or with a matching digest
/// on an unsigned manifest, oci-client rejects version 1. A schema 2 digest mismatch
/// gives the same verification error, so the fallback checks the refetched version.
fn refused(e: &OciDistributionError) -> bool {
    matches!(
        e,
        OciDistributionError::DigestError(DigestError::VerificationError { .. })
            | OciDistributionError::UnsupportedSchemaVersionError(1)
    )
}

/// Check a schema 1 payload against every announced or pinned digest. Return `None`
/// for other manifest versions. With neither digest, integrity depends on the transport.
/// HTTPS is the default. Insecure registries use plain HTTP.
async fn pull(
    client: &oci_client::Client,
    creds: &Creds,
    reference: &Reference,
) -> Result<Option<Pulled>> {
    let direct = Direct::new(client, creds, reference).await?;
    let (body, announced) = direct.manifest().await?;
    // Without `Docker-Content-Digest` on HEAD, oci-client fetches the manifest again.
    // Pinning the digest of the signed response bytes then fails the payload check.
    let expected = announced
        .iter()
        .map(String::as_str)
        .chain(reference.digest());
    Ok(verified(&body, expected)?.map(|image| Pulled { image, direct }))
}

/// Return `None` for a body outside schema 1. Check the payload against each expected
/// digest, if any, before parsing the image. The digest excludes the surrounding bytes.
/// With `alg` set to `none`, the `formatLength` and `formatTail` fields are unsigned too.
fn verified<'a>(body: &[u8], expected: impl IntoIterator<Item = &'a str>) -> Result<Option<Image>> {
    if schema_version(body) != Some(1) {
        return Ok(None);
    }
    let payload = payload(body)?;
    for digest in expected {
        check_digest(&payload, digest)?;
    }
    parse(&payload).map(Some)
}

fn schema_version(body: &[u8]) -> Option<u64> {
    #[derive(serde::Deserialize)]
    struct Versioned {
        #[serde(rename = "schemaVersion")]
        schema_version: u64,
    }
    // Unparseable is not schema 1 either: the caller then reports oci-client's error.
    serde_json::from_slice::<Versioned>(body)
        .ok()
        .map(|v| v.schema_version)
}

/// In libtrust's pretty JWS format, `formatLength` selects a prefix of the response body.
/// Append the protected header's base64url-decoded `formatTail` to close the JSON.
/// All signatures must yield the same payload. Without `signatures`, the entire body
/// is the payload. Reject an empty signature list because it specifies no payload.
fn payload(body: &[u8]) -> Result<Vec<u8>> {
    #[derive(serde::Deserialize)]
    struct Signed {
        signatures: Option<Vec<Signature>>,
    }
    #[derive(serde::Deserialize)]
    struct Signature {
        protected: String,
    }
    #[derive(serde::Deserialize)]
    struct Protected {
        #[serde(rename = "formatLength")]
        format_length: usize,
        #[serde(rename = "formatTail")]
        format_tail: String,
    }
    let b64 = base64::engine::general_purpose::URL_SAFE_PAD_INDIFFERENT;
    let signed: Signed = serde_json::from_slice(body).context("parsing the manifest")?;
    let Some(signatures) = signed.signatures else {
        return Ok(body.to_vec());
    };
    let mut payload: Option<Vec<u8>> = None;
    for sig in signatures {
        let header = b64
            .decode(&sig.protected)
            .context("decoding a manifest signature's protected header")?;
        let header: Protected = serde_json::from_slice(&header)
            .context("parsing a manifest signature's protected header")?;
        let head = body
            .get(..header.format_length)
            .context("a manifest signature's formatLength is past the manifest's end")?;
        let mut this = head.to_vec();
        this.extend(
            b64.decode(&header.format_tail)
                .context("decoding a manifest signature's formatTail")?,
        );
        match &payload {
            Some(p) => ensure!(
                *p == this,
                "the manifest's signatures sign different payloads"
            ),
            None => payload = Some(this),
        }
    }
    payload.context("the manifest's signature list is empty")
}

fn check_digest(payload: &[u8], expected: &str) -> Result<()> {
    ensure!(
        expected.starts_with("sha256:"),
        "{expected} is not a sha256 digest; schema 1 manifests are digested with sha256"
    );
    let actual = sha256_digest(payload);
    ensure!(
        actual == expected,
        "the manifest digest is {actual}, not the expected {expected}"
    );
    Ok(())
}

/// `sha256:` and the hex SHA-256 of `b`.
fn sha256_digest(b: &[u8]) -> String {
    let hex: String = Sha256::digest(b)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// Skip throwaway and empty-tar layers and mark both `empty_layer` in the history.
/// Docker's schema 1 reader skips throwaways but downloads empty tars. A pull fails
/// if all layers are skipped.
///
/// Docker also collapses consecutive entries with the same v1 ID and checks `parent`
/// IDs. This reader ignores v1 IDs because applying the same layer twice in succession
/// gives the same flattened filesystem.
fn parse(payload: &[u8]) -> Result<Image> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Manifest {
        schema_version: u64,
        architecture: Option<String>,
        fs_layers: Vec<FsLayer>,
        history: Vec<History>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct FsLayer {
        blob_sum: String,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct History {
        v1_compatibility: String,
    }
    let m: Manifest = serde_json::from_slice(payload).context("parsing the schema 1 manifest")?;
    ensure!(
        m.schema_version == 1,
        "the manifest's payload has schema version {}",
        m.schema_version
    );
    ensure!(
        !m.fs_layers.is_empty() && m.fs_layers.len() == m.history.len(),
        "the schema 1 manifest has {} layers and {} history entries",
        m.fs_layers.len(),
        m.history.len()
    );
    let mut layers = Vec::new();
    let mut history = Vec::new();
    let mut newest = None;
    // Listed newest first; applied oldest first.
    for (layer, h) in m.fs_layers.iter().zip(&m.history).rev() {
        ensure!(
            is_sha256_digest(&layer.blob_sum),
            "the schema 1 manifest names layer {:?}, not a sha256 digest",
            layer.blob_sum
        );
        let v1: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&h.v1_compatibility)
                .context("parsing a schema 1 layer's v1Compatibility")?;
        let throwaway = v1.get("throwaway").and_then(|t| t.as_bool()) == Some(true);
        let empty = throwaway || layer.blob_sum == EMPTY_LAYER;
        if !empty {
            layers.push(layer.blob_sum.clone());
        }
        history.push(history_entry(&v1, empty));
        newest = Some(v1);
    }
    let mut config = newest.unwrap_or_default();
    // Strip v1 layer bookkeeping before caching the rest of the newest image's metadata.
    for key in ["id", "parent", "parent_id", "layer_id", "Size", "throwaway"] {
        config.remove(key);
    }
    if !config.contains_key("architecture")
        && let Some(arch) = m.architecture
    {
        config.insert("architecture".into(), arch.into());
    }
    config
        .entry("os")
        .or_insert_with(|| serde_json::Value::from("linux"));
    config.insert("history".into(), history.into());
    Ok(Image {
        layers,
        config: serde_json::Value::Object(config).to_string(),
    })
}

/// The `history` entry of one v1 image: when, by whom and with what command it was made.
fn history_entry(
    v1: &serde_json::Map<String, serde_json::Value>,
    empty: bool,
) -> serde_json::Value {
    let mut entry = serde_json::Map::new();
    for key in ["created", "author", "comment"] {
        if let Some(v) = v1.get(key).filter(|v| v.is_string()) {
            entry.insert(key.into(), v.clone());
        }
    }
    let created_by = v1
        .get("container_config")
        .and_then(|c| c.get("Cmd"))
        .and_then(|c| c.as_array())
        .map(|argv| {
            argv.iter()
                .filter_map(|a| a.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        });
    if let Some(created_by) = created_by.filter(|c| !c.is_empty()) {
        entry.insert("created_by".into(), created_by.into());
    }
    if empty {
        entry.insert("empty_layer".into(), true.into());
    }
    serde_json::Value::Object(entry)
}

/// `sha256:` and 64 lowercase hex digits: what goes into a blob URL.
fn is_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Direct reqwest requests for the schema 1 manifest and blob sizes, using the
/// repository's pull credentials.
pub(super) struct Direct {
    http: reqwest::Client,
    /// `scheme://registry/v2/repository`.
    base: String,
    /// `?ns=…` when the reference goes through a mirror.
    query: String,
    reference: String,
    /// Bearer token from the registry's token service or the configured credentials.
    token: Option<String>,
    creds: Creds,
}

impl Direct {
    async fn new(
        client: &oci_client::Client,
        creds: &Creds,
        reference: &Reference,
    ) -> Result<Direct> {
        let mut b = reqwest::Client::builder();
        if let Some(pem) = &creds.ca_pem {
            b = b.tls_certs_merge(
                crate::registry::ca_certs(pem).context("parsing the registry CA")?,
            );
        }
        let auth = creds.auth();
        // oci-client keeps its cached token private. On fallback, authentication probes
        // `/v2/` again unless a static bearer token is set. A bearer challenge adds a
        // token request.
        let token = crate::registry::with_anyhow_retry(
            &format!("authenticating to {}", reference.resolve_registry()),
            || async {
                Ok(client
                    .auth(reference, &auth, RegistryOperation::Pull)
                    .await?)
            },
        )
        .await?;
        // A bearer token can come from the token service or from `creds`. Without one,
        // direct requests use the configured Basic credentials or remain anonymous.
        Ok(Direct {
            http: b.build().context("building the registry HTTP client")?,
            base: format!(
                "{}://{}/v2/{}",
                if creds.insecure { "http" } else { "https" },
                reference.resolve_registry(),
                reference.repository()
            ),
            query: reference
                .namespace()
                .map(|ns| format!("?ns={ns}"))
                .unwrap_or_default(),
            reference: reference
                .digest()
                .or(reference.tag())
                .unwrap_or("latest")
                .to_string(),
            token,
            creds: creds.clone(),
        })
    }

    fn authorize(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.token {
            Some(t) => req.bearer_auth(t),
            None => self.creds.apply(req),
        }
    }

    /// Schema 1 omits layer sizes. A blob `HEAD` supplies each descriptor's size, so the
    /// download cap relies on the registry's reported length.
    pub(super) async fn descriptors(&self, image: &Image) -> Result<Vec<OciDescriptor>> {
        use futures::{StreamExt, TryStreamExt};
        const SIZE_QUERIES: usize = 8;
        // Owned digests: a stream over borrowed ones makes the future too general to be `Send`.
        futures::stream::iter(image.layers.clone())
            .map(|digest| async move {
                Ok(OciDescriptor {
                    // The gzip media type is a placeholder. The merger checks the magic bytes.
                    media_type: IMAGE_DOCKER_LAYER_GZIP_MEDIA_TYPE.to_string(),
                    size: self.blob_size(&digest).await?,
                    digest,
                    ..Default::default()
                })
            })
            .buffered(SIZE_QUERIES)
            .try_collect()
            .await
    }

    /// Return the manifest bytes and any announced digest. Retry a truncated body or
    /// back-pressure response. Other HTTP errors and oversized manifests are final.
    async fn manifest(&self) -> Result<(Vec<u8>, Option<String>)> {
        let url = format!("{}/manifests/{}{}", self.base, self.reference, self.query);
        crate::registry::with_anyhow_retry(&format!("pulling {url}"), || async {
            let sent = self
                .authorize(self.http.get(&url))
                .header(
                    reqwest::header::ACCEPT,
                    format!("{SIGNED_MEDIA_TYPE}, {MEDIA_TYPE}"),
                )
                .send()
                .await
                .and_then(crate::registry::turned_away);
            let mut resp = sent.with_context(|| format!("pulling {url}"))?;
            ensure!(
                resp.status().is_success(),
                "pulling {url}: the registry answered {}",
                resp.status()
            );
            let announced = resp
                .headers()
                .get("Docker-Content-Digest")
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .map(str::to_string);
            let mut body = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .with_context(|| format!("reading {url}"))?
            {
                ensure!(
                    body.len().saturating_add(chunk.len()) <= MAX_MANIFEST,
                    "{url}: the manifest is over {MAX_MANIFEST} bytes"
                );
                body.extend_from_slice(&chunk);
            }
            Ok((body, announced))
        })
        .await
    }

    /// A blob's size, from the `Content-Length` its `HEAD` answers.
    async fn blob_size(&self, digest: &str) -> Result<i64> {
        let url = format!("{}/blobs/{digest}{}", self.base, self.query);
        let resp = crate::registry::with_request_retry(&format!("sizing {url}"), || {
            self.authorize(self.http.head(&url)).send()
        })
        .await
        .with_context(|| format!("sizing {url}"))?;
        ensure!(
            resp.status().is_success(),
            "sizing {url}: the registry answered {}",
            resp.status()
        );
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .with_context(|| format!("sizing {url}: no Content-Length"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::tar_of;
    use super::*;
    use anyhow::bail;

    const MYSQL: &[u8] = include_bytes!("../testdata/mysql-5.7.12.schema1.json");
    /// What Docker Hub announces for `mysql:5.7.12` as its `Docker-Content-Digest`.
    const MYSQL_DIGEST: &str =
        "sha256:85a69965ab9cffd7bbfa70ac2dc2f2915859a91de7377fa4b59b363a9fe8c5d3";

    #[test]
    fn a_signed_manifest_is_digested_without_its_signatures() {
        let payload = payload(MYSQL).unwrap();
        check_digest(&payload, MYSQL_DIGEST).unwrap();
        // The bytes served are not what the digest covers: what oci-client checked.
        assert!(check_digest(MYSQL, MYSQL_DIGEST).is_err());
        assert!(
            check_digest(
                &payload,
                "sha256:8293ad56dcfea9f6021e3b3b710dc212b09a486ac5dc74ae7a83a8a1920fb12d"
            )
            .is_err()
        );
    }

    #[test]
    fn a_digest_that_is_not_sha256_is_refused() {
        let e = check_digest(b"{}", "sha512:00").unwrap_err();
        assert!(format!("{e}").contains("is not a sha256 digest"), "{e}");
    }

    #[test]
    fn a_tampered_manifest_fails_its_digest() {
        let tampered = String::from_utf8(MYSQL.to_vec())
            .unwrap()
            .replacen("mysqld", "mysqlx", 1);
        let payload = payload(tampered.as_bytes()).unwrap();
        assert!(check_digest(&payload, MYSQL_DIGEST).is_err());
    }

    #[test]
    fn an_unsigned_manifest_is_its_own_payload() {
        let body = br#"{"schemaVersion":1,"fsLayers":[],"history":[]}"#;
        assert_eq!(payload(body).unwrap(), body);
        assert_eq!(schema_version(body), Some(1));
    }

    #[test]
    fn a_format_length_past_the_end_is_refused() {
        let protected = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"formatLength":99999,"formatTail":"fQ"}"#);
        let body = format!(r#"{{"schemaVersion":1,"signatures":[{{"protected":"{protected}"}}]}}"#);
        assert!(payload(body.as_bytes()).is_err());
    }

    /// A protected header saying the payload is the first `len` bytes then `tail`.
    fn protected(len: usize, tail: &[u8]) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = serde_json::json!({"formatLength": len, "formatTail": b64.encode(tail)});
        b64.encode(header.to_string())
    }

    #[test]
    fn conflicting_signatures_are_refused() {
        let body = format!(
            r#"{{"schemaVersion":1,"signatures":[{{"protected":"{}"}},{{"protected":"{}"}}]}}"#,
            protected(1, b"}"),
            protected(1, b"\"}"),
        );
        let e = payload(body.as_bytes()).unwrap_err();
        assert!(format!("{e:#}").contains("different payloads"), "{e:#}");
        // Signatures that agree are one payload.
        let agreeing = format!(
            r#"{{"schemaVersion":1,"signatures":[{{"protected":"{0}"}},{{"protected":"{0}"}}]}}"#,
            protected(1, b"}"),
        );
        assert_eq!(payload(agreeing.as_bytes()).unwrap(), b"{}");
    }

    #[test]
    fn a_format_tail_that_is_not_base64_is_refused() {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = b64.encode(br#"{"formatLength":1,"formatTail":"!!"}"#);
        let body = format!(r#"{{"schemaVersion":1,"signatures":[{{"protected":"{header}"}}]}}"#);
        let e = payload(body.as_bytes()).unwrap_err();
        assert!(format!("{e:#}").contains("formatTail"), "{e:#}");
    }

    #[test]
    fn an_empty_signature_list_is_refused() {
        let body = br#"{"schemaVersion":1,"fsLayers":[],"history":[],"signatures":[]}"#;
        let e = payload(body).unwrap_err();
        assert!(
            format!("{e:#}").contains("signature list is empty"),
            "{e:#}"
        );
    }

    #[test]
    fn only_a_schema1_refusal_falls_back() {
        let digest = |expected: &str| {
            OciDistributionError::DigestError(DigestError::VerificationError {
                expected: expected.into(),
                actual: "sha256:b".into(),
            })
        };
        assert!(refused(&digest("sha256:a")));
        assert!(refused(
            &OciDistributionError::UnsupportedSchemaVersionError(1)
        ));
        assert!(!refused(
            &OciDistributionError::UnsupportedSchemaVersionError(3)
        ));
        assert!(!refused(&OciDistributionError::GenericError(None)));
        assert!(!refused(&OciDistributionError::DigestError(
            DigestError::UnsupportedAlgorithm("md5".into())
        )));
    }

    /// `formatLength` and `formatTail` can preserve the genuine payload even when the
    /// surrounding body contains a forged history. Only the payload supplies the image.
    #[test]
    fn what_is_read_is_the_payload_the_digest_covers() {
        let genuine = payload(MYSQL).unwrap();
        let cut = b"\"history\": [";
        let at = genuine.windows(cut.len()).position(|w| w == cut).unwrap() + cut.len();
        let (head, tail) = genuine.split_at(at);
        let forged: Vec<String> = (0..19)
            .map(|_| {
                serde_json::json!({
                    "v1Compatibility": r#"{"id":"evil","config":{"Cmd":["evil"]}}"#
                })
                .to_string()
            })
            .collect();
        let mut body = head.to_vec();
        body.extend_from_slice(forged.join(",").as_bytes());
        body.extend_from_slice(
            format!(
                r#"], "signatures": [{{"protected":"{}"}}]}}"#,
                protected(head.len(), tail)
            )
            .as_bytes(),
        );
        // The forged body itself reads as the forged image.
        let forged = parse(&body).unwrap();
        assert!(forged.config.contains("evil"));
        let image = verified(&body, [MYSQL_DIGEST]).unwrap().unwrap();
        let c: serde_json::Value = serde_json::from_str(&image.config).unwrap();
        assert_eq!(c["config"]["Cmd"], serde_json::json!(["mysqld"]));
        assert!(!image.config.contains("evil"));
        assert_eq!(image.layers, parse(MYSQL).unwrap().layers);
    }

    #[test]
    fn a_manifest_that_is_not_schema1_is_left_to_oci_client() {
        let body = br#"{"schemaVersion":2,"layers":[]}"#;
        assert!(verified(body, []).unwrap().is_none());
        assert!(verified(b"not json", []).unwrap().is_none());
    }

    #[test]
    fn an_image_of_only_empty_layers_has_none() {
        let body = serde_json::json!({
            "schemaVersion": 1,
            "fsLayers": [
                {"blobSum": format!("sha256:{}", "b".repeat(64))},
                {"blobSum": EMPTY_LAYER},
            ],
            "history": [
                {"v1Compatibility": r#"{"id":"2","throwaway":true}"#},
                {"v1Compatibility": r#"{"id":"1"}"#},
            ],
        });
        let image = parse(body.to_string().as_bytes()).unwrap();
        assert!(image.layers.is_empty());
    }

    #[test]
    fn the_layers_are_oldest_first_without_empty_ones() {
        let image = parse(MYSQL).unwrap();
        // 19 history entries, 8 of them the empty layer of a metadata-only step.
        assert_eq!(image.layers.len(), 11);
        assert!(image.layers.iter().all(|l| l != EMPTY_LAYER));
        assert!(
            image.layers[0].starts_with("sha256:51f5c6a04d83"),
            "base layer first"
        );
        assert!(
            image.layers[10].starts_with("sha256:6eda8dacf10a"),
            "newest layer last"
        );
    }

    #[test]
    fn the_config_is_the_newest_v1_image() {
        let image = parse(MYSQL).unwrap();
        let c: serde_json::Value = serde_json::from_str(&image.config).unwrap();
        assert_eq!(c["config"]["Cmd"], serde_json::json!(["mysqld"]));
        assert_eq!(
            c["config"]["Entrypoint"],
            serde_json::json!(["docker-entrypoint.sh"])
        );
        assert_eq!(c["architecture"], "amd64");
        assert_eq!(c["os"], "linux");
        assert!(c.get("id").is_none() && c.get("parent").is_none());
        let history = c["history"].as_array().unwrap();
        assert_eq!(history.len(), 19);
        assert_eq!(
            history.iter().filter(|h| h["empty_layer"] == true).count(),
            8
        );
        assert!(
            history[0]["created_by"]
                .as_str()
                .unwrap()
                .contains("ADD file:")
        );
        let parsed = super::super::parse_config(&image.config);
        assert_eq!(parsed.cmd, ["mysqld"]);
        assert_eq!(parsed.exposed_ports, [3306]);
        assert!(
            parsed
                .env
                .contains(&("MYSQL_VERSION".into(), "5.7.12-1debian8".into()))
        );
    }

    #[test]
    fn throwaway_layers_are_skipped() {
        let body = serde_json::json!({
            "schemaVersion": 1,
            "fsLayers": [
                {"blobSum": format!("sha256:{}", "b".repeat(64))},
                {"blobSum": format!("sha256:{}", "a".repeat(64))},
            ],
            "history": [
                {"v1Compatibility": r#"{"id":"2","throwaway":true,"config":{"Cmd":["sh"]}}"#},
                {"v1Compatibility": r#"{"id":"1"}"#},
            ],
        });
        let image = parse(body.to_string().as_bytes()).unwrap();
        assert_eq!(image.layers, [format!("sha256:{}", "a".repeat(64))]);
    }

    #[test]
    fn a_layer_that_is_not_a_digest_is_refused() {
        let body = serde_json::json!({
            "schemaVersion": 1,
            "fsLayers": [{"blobSum": "sha256:../../x"}],
            "history": [{"v1Compatibility": "{}"}],
        });
        assert!(parse(body.to_string().as_bytes()).is_err());
    }

    #[test]
    fn mismatched_layers_and_history_are_refused() {
        let body = serde_json::json!({
            "schemaVersion": 1,
            "fsLayers": [{"blobSum": format!("sha256:{}", "a".repeat(64))}],
            "history": [],
        });
        assert!(parse(body.to_string().as_bytes()).is_err());
    }

    /// One request a [`Stub`] answered.
    #[derive(Clone, Debug)]
    struct Req {
        method: String,
        path: String,
        query: String,
        accept: String,
        authorization: Option<String>,
    }

    impl Req {
        /// The direct refetch, which alone asks for the signed schema 1 form.
        fn refetch(&self) -> bool {
            self.accept.contains(SIGNED_MEDIA_TYPE)
        }
    }

    /// A plain-HTTP registry answering each connection's one request with `answer`. Its
    /// listener and accept thread live until the test process exits.
    struct Stub {
        addr: std::net::SocketAddr,
        seen: std::sync::Arc<std::sync::Mutex<Vec<Req>>>,
    }

    impl Stub {
        fn start(
            answer: impl Fn(&Req, std::net::SocketAddr) -> Vec<u8> + Send + Sync + 'static,
        ) -> Stub {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let (log, answer) = (seen.clone(), std::sync::Arc::new(answer));
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let (log, answer) = (log.clone(), answer.clone());
                    std::thread::spawn(move || {
                        use std::io::Write;
                        stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                            .unwrap();
                        let Some(req) = read_request(&stream) else {
                            return;
                        };
                        log.lock().unwrap().push(req.clone());
                        let _ = stream.write_all(&answer(&req, addr));
                    });
                }
            });
            Stub { addr, seen }
        }

        fn seen(&self) -> Vec<Req> {
            self.seen.lock().unwrap().clone()
        }
    }

    fn read_request(stream: &std::net::TcpStream) -> Option<Req> {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(stream.try_clone().ok()?);
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let mut parts = line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?;
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut req = Req {
            method,
            path: path.to_string(),
            query: query.to_string(),
            accept: String::new(),
            authorization: None,
        };
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).ok()? == 0 || h.trim().is_empty() {
                return Some(req);
            }
            if let Some((name, value)) = h.split_once(':') {
                if name.eq_ignore_ascii_case("accept") {
                    req.accept = value.trim().to_string();
                } else if name.eq_ignore_ascii_case("authorization") {
                    req.authorization = Some(value.trim().to_string());
                }
            }
        }
    }

    /// An HTTP response; a `HEAD`'s carries the length of `body` but not the body.
    fn reply(req: &Req, status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut r = format!("HTTP/1.1 {status} X\r\n");
        for (name, value) in headers {
            r.push_str(&format!("{name}: {value}\r\n"));
        }
        r.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let mut r = r.into_bytes();
        if req.method != "HEAD" {
            r.extend_from_slice(body);
        }
        r
    }

    /// A signed schema 1 image of four entries, newest first: a throwaway `CMD`, a plain
    /// tar layer, an empty-tar layer and a gzipped base layer. Neither skipped layer is
    /// served.
    struct Fixture {
        body: Vec<u8>,
        /// The payload's digest, which the registry announces.
        digest: String,
        blobs: std::collections::HashMap<String, Vec<u8>>,
    }

    fn fixture() -> Fixture {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_of("etc/base", b"base")).unwrap();
        let base = gz.finish().unwrap();
        // A schema 1 layer is taken for gzip; this one is not, and still applies.
        let top = tar_of("etc/top", b"top");
        let throwaway = sha256_digest(b"never fetched");
        let manifest = serde_json::json!({
            "schemaVersion": 1,
            "name": "img",
            "tag": "old",
            "architecture": "amd64",
            "fsLayers": [
                {"blobSum": throwaway},
                {"blobSum": sha256_digest(&top)},
                {"blobSum": EMPTY_LAYER},
                {"blobSum": sha256_digest(&base)},
            ],
            "history": [
                {"v1Compatibility": r#"{"id":"4","parent":"3","throwaway":true,"config":{"Cmd":["/run.sh"]}}"#},
                {"v1Compatibility": r#"{"id":"3","parent":"2"}"#},
                {"v1Compatibility": r#"{"id":"2","parent":"1"}"#},
                {"v1Compatibility": r#"{"id":"1"}"#},
            ],
        });
        let payload = serde_json::to_vec_pretty(&manifest).unwrap();
        let (head, tail) = payload.split_at(payload.len() - 2);
        assert_eq!(tail, b"\n}");
        let mut body = head.to_vec();
        body.extend_from_slice(
            format!(
                r#",
   "signatures": [{{"header":{{"alg":"none"}},"signature":"","protected":"{}"}}]"#,
                protected(head.len(), tail)
            )
            .as_bytes(),
        );
        body.extend_from_slice(tail);
        Fixture {
            digest: sha256_digest(&payload),
            blobs: [(sha256_digest(&base), base), (sha256_digest(&top), top)].into(),
            body,
        }
    }

    /// How a [`serve`]d registry misbehaves.
    #[derive(Default)]
    struct Quirks {
        /// What `Docker-Content-Digest` announces, instead of the payload's digest.
        announced: Option<String>,
        /// Send no `Docker-Content-Digest`.
        no_digest_header: bool,
        /// The manifest served, instead of the fixture's.
        manifest: Option<Vec<u8>>,
        /// The status the direct refetch is answered with.
        refetch_status: Option<u16>,
        /// The body the direct refetch is answered with, instead of the manifest.
        refetch_body: Option<Vec<u8>>,
        /// Cut the first refetch's body short.
        cut_refetch: bool,
        /// Answer a blob `HEAD` with no `Content-Length`.
        no_length: bool,
        /// Ask for a bearer token, `T`.
        bearer: bool,
    }

    fn serve(quirks: Quirks) -> Stub {
        let f = fixture();
        let announced = quirks.announced.clone().unwrap_or(f.digest.clone());
        let manifest = quirks.manifest.clone().unwrap_or(f.body.clone());
        let cut = std::sync::atomic::AtomicBool::new(quirks.cut_refetch);
        Stub::start(move |req, addr| {
            if req.path == "/token" {
                return reply(req, 200, &[], br#"{"token":"T"}"#);
            }
            if req.path == "/v2/" {
                if quirks.bearer {
                    let challenge = format!(r#"Bearer realm="http://{addr}/token",service="stub""#);
                    return reply(req, 401, &[("WWW-Authenticate", challenge.as_str())], b"{}");
                }
                return reply(req, 200, &[], b"{}");
            }
            if req.path.contains("/manifests/") {
                if req.refetch()
                    && let Some(status) = quirks.refetch_status
                {
                    return reply(req, status, &[], b"{}");
                }
                let mut headers = vec![("Content-Type", SIGNED_MEDIA_TYPE)];
                if !quirks.no_digest_header {
                    headers.push(("Docker-Content-Digest", announced.as_str()));
                }
                let body = match &quirks.refetch_body {
                    Some(b) if req.refetch() => b,
                    _ => &manifest,
                };
                let mut r = reply(req, 200, &headers, body);
                if req.refetch() && cut.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    r.truncate(r.len() - manifest.len() / 2);
                }
                return r;
            }
            if let Some((_, digest)) = req.path.split_once("/blobs/")
                && let Some(blob) = f.blobs.get(digest)
            {
                if req.method == "HEAD" && quirks.no_length {
                    return b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
                }
                return reply(req, 200, &[], blob);
            }
            reply(req, 404, &[], b"{}")
        })
    }

    /// Plain-HTTP credentials, with the TLS provider installed that a client needs to be
    /// built, whichever test runs first.
    fn insecure() -> Creds {
        let _ = vk_tls::install_default();
        Creds {
            insecure: true,
            ..Creds::default()
        }
    }

    /// The layers a pull of `reference` would download, the way `pull_merged` finds them.
    async fn layers(reference: &Reference, creds: &Creds) -> Result<Vec<OciDescriptor>> {
        let _ = vk_tls::install_default();
        let client = creds.client();
        let refusal =
            match crate::registry::pull_image_manifest(&client, reference, &creds.auth()).await {
                Ok(_) => bail!("oci-client took the manifest"),
                Err(e) => e,
            };
        let pulled = fallback(&client, creds, reference, refusal).await?;
        pulled.direct.descriptors(&pulled.image).await
    }

    fn reference(stub: &Stub, at: &str) -> Reference {
        format!("{}/img{at}", stub.addr).parse().unwrap()
    }

    /// Retry a truncated manifest and fetch only the gzip base layer and plain tar top layer.
    #[tokio::test]
    async fn a_schema1_image_pulls_and_flattens() {
        let _ = vk_tls::install_default();
        let stub = serve(Quirks {
            cut_refetch: true,
            ..Quirks::default()
        });
        let dir = std::env::temp_dir();
        let (merger, count) = super::super::pull_merged(
            &format!("{}/img:old", stub.addr),
            &insecure(),
            &dir,
            &|_| {},
        )
        .await
        .unwrap();
        assert_eq!(count, 2);
        let mut out = Vec::new();
        merger.finish_to(&mut out).unwrap();
        let mut files = Vec::new();
        for e in tar::Archive::new(std::io::Cursor::new(&out))
            .entries()
            .unwrap()
        {
            let mut e = e.unwrap();
            let mut data = String::new();
            std::io::Read::read_to_string(&mut e, &mut data).unwrap();
            files.push((e.path().unwrap().to_string_lossy().into_owned(), data));
        }
        files.sort();
        assert_eq!(
            files,
            [
                ("etc/base".to_string(), "base".to_string()),
                ("etc/top".to_string(), "top".to_string())
            ]
        );
        let seen = stub.seen();
        let f = fixture();
        let fetched: Vec<_> = seen
            .iter()
            .filter(|r| r.method == "GET" && r.path.contains("/blobs/"))
            .map(|r| r.path.rsplit('/').next().unwrap().to_string())
            .collect();
        assert_eq!(fetched.len(), 2, "{seen:?}");
        assert!(fetched.iter().all(|d| f.blobs.contains_key(d)), "{seen:?}");
        assert_eq!(seen.iter().filter(|r| r.refetch()).count(), 2, "{seen:?}");
    }

    #[tokio::test]
    async fn a_schema1_config_is_fetched() {
        let _ = vk_tls::install_default();
        let stub = serve(Quirks::default());
        let json = super::super::fetch_config(&format!("{}/img:old", stub.addr), &insecure())
            .await
            .unwrap();
        let c: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(c["architecture"], "amd64");
        assert_eq!(c["history"].as_array().unwrap().len(), 4);
        assert_eq!(super::super::parse_config(&json).cmd, ["/run.sh"]);
    }

    #[tokio::test]
    async fn a_pinned_reference_pulls_when_the_payload_matches() {
        let stub = serve(Quirks::default());
        let pinned = reference(&stub, &format!("@{}", fixture().digest));
        let layers = layers(&pinned, &insecure()).await.unwrap();
        assert_eq!(layers.len(), 2);
        let f = fixture();
        assert!(
            layers
                .iter()
                .all(|l| f.blobs[&l.digest].len() as i64 == l.size)
        );
        let refetch = stub.seen().into_iter().find(Req::refetch).unwrap();
        assert!(refetch.path.ends_with(&fixture().digest), "{refetch:?}");
    }

    #[tokio::test]
    async fn a_pinned_digest_the_payload_does_not_match_is_refused() {
        let stub = serve(Quirks::default());
        let wrong = sha256_digest(b"another manifest");
        let e = layers(&reference(&stub, &format!("@{wrong}")), &insecure())
            .await
            .unwrap_err();
        let e = format!("{e:#}");
        assert!(e.contains(&format!("not the expected {wrong}")), "{e}");
        assert!(e.contains("Invalid digest"), "{e}");
    }

    #[tokio::test]
    async fn an_announced_digest_the_payload_does_not_match_is_refused() {
        let wrong = sha256_digest(b"another manifest");
        let stub = serve(Quirks {
            announced: Some(wrong.clone()),
            ..Quirks::default()
        });
        let e = layers(&reference(&stub, ":old"), &insecure())
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains(&format!("not the expected {wrong}")),
            "{e:#}"
        );
    }

    /// A pinned reference is checked against the announced digest too.
    #[tokio::test]
    async fn a_pinned_reference_and_a_mismatching_announced_digest_are_refused() {
        let wrong = sha256_digest(b"another manifest");
        let stub = serve(Quirks {
            announced: Some(wrong.clone()),
            ..Quirks::default()
        });
        let pinned = reference(&stub, &format!("@{}", fixture().digest));
        let e = layers(&pinned, &insecure()).await.unwrap_err();
        assert!(
            format!("{e:#}").contains(&format!("not the expected {wrong}")),
            "{e:#}"
        );
    }

    /// With no digest announced or pinned, the pull rests on the transport's integrity.
    #[tokio::test]
    async fn a_tag_without_an_announced_digest_pulls() {
        let stub = serve(Quirks {
            no_digest_header: true,
            ..Quirks::default()
        });
        let layers = layers(&reference(&stub, ":old"), &insecure())
            .await
            .unwrap();
        assert_eq!(layers.len(), 2);
        assert!(stub.seen().iter().any(Req::refetch));
    }

    /// A schema 2 manifest whose digest is wrong is oci-client's error to report.
    #[tokio::test]
    async fn a_schema2_manifest_refused_reports_oci_clients_error() {
        let stub = serve(Quirks {
            manifest: Some(br#"{"schemaVersion":2,"layers":[]}"#.to_vec()),
            ..Quirks::default()
        });
        let e = layers(&reference(&stub, ":old"), &insecure())
            .await
            .unwrap_err();
        assert!(
            matches!(
                e.downcast_ref::<OciDistributionError>(),
                Some(OciDistributionError::DigestError(_))
            ),
            "{e:#}"
        );
        assert!(!format!("{e:#}").contains("schema 1"), "{e:#}");
        assert!(stub.seen().iter().any(Req::refetch));
    }

    #[tokio::test]
    async fn a_failed_refetch_reports_both_errors() {
        let stub = serve(Quirks {
            refetch_status: Some(500),
            ..Quirks::default()
        });
        let e = layers(&reference(&stub, ":old"), &insecure())
            .await
            .unwrap_err();
        assert!(
            matches!(
                e.downcast_ref::<OciDistributionError>(),
                Some(OciDistributionError::DigestError(_))
            ),
            "{e:#}"
        );
        let e = format!("{e:#}");
        assert!(e.contains("Invalid digest"), "{e}");
        assert!(e.contains("500"), "{e}");
        // HTTP 500 is final.
        assert_eq!(stub.seen().iter().filter(|r| r.refetch()).count(), 1);
    }

    #[tokio::test]
    async fn an_oversized_manifest_is_refused() {
        let stub = serve(Quirks {
            refetch_body: Some(vec![b' '; MAX_MANIFEST + 1]),
            ..Quirks::default()
        });
        let e = layers(&reference(&stub, ":old"), &insecure())
            .await
            .unwrap_err();
        assert!(
            format!("{e:#}").contains(&format!("over {MAX_MANIFEST} bytes")),
            "{e:#}"
        );
        assert_eq!(stub.seen().iter().filter(|r| r.refetch()).count(), 1);
    }

    /// The fallback rejects an unusable CA before contacting the registry.
    #[tokio::test]
    async fn a_ca_without_a_certificate_is_refused() {
        let creds = Creds {
            ca_pem: Some(b"junk".to_vec()),
            ..Creds::default()
        };
        let reference: Reference = "127.0.0.1:1/img:old".parse().unwrap();
        let e = Direct::new(&insecure().client(), &creds, &reference)
            .await
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("holds no certificate"), "{e:#}");
    }

    #[tokio::test]
    async fn a_layer_without_a_size_is_refused() {
        let stub = serve(Quirks {
            no_length: true,
            ..Quirks::default()
        });
        let e = layers(&reference(&stub, ":old"), &insecure())
            .await
            .unwrap_err();
        assert!(format!("{e:#}").contains("no Content-Length"), "{e:#}");
    }

    /// Through a mirror, the direct requests name the upstream registry as oci-client does.
    #[tokio::test]
    async fn a_mirror_is_asked_for_the_upstream_namespace() {
        let stub = serve(Quirks::default());
        let mut mirrored: Reference = "docker.io/library/img:old".parse().unwrap();
        mirrored.set_mirror_registry(stub.addr.to_string());
        layers(&mirrored, &insecure()).await.unwrap();
        let seen = stub.seen();
        let ns = seen
            .iter()
            .find(|r| r.path.contains("/manifests/") && !r.refetch())
            .map(|r| r.query.clone())
            .unwrap();
        assert!(ns.starts_with("ns="), "{seen:?}");
        let direct: Vec<_> = seen
            .iter()
            .filter(|r| r.refetch() || r.method == "HEAD")
            .collect();
        assert_eq!(direct.len(), 3, "{seen:?}");
        assert!(
            direct
                .iter()
                .all(|r| r.query == ns && r.path.starts_with("/v2/library/img/")),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn the_direct_requests_carry_the_registry_token() {
        let stub = serve(Quirks {
            bearer: true,
            ..Quirks::default()
        });
        layers(&reference(&stub, ":old"), &insecure())
            .await
            .unwrap();
        let seen = stub.seen();
        let direct: Vec<_> = seen
            .iter()
            .filter(|r| r.refetch() || r.method == "HEAD")
            .collect();
        assert!(!direct.is_empty());
        assert!(
            direct
                .iter()
                .all(|r| r.authorization.as_deref() == Some("Bearer T")),
            "{seen:?}"
        );
    }

    #[tokio::test]
    async fn without_a_token_the_direct_requests_carry_the_basic_pair() {
        let stub = serve(Quirks::default());
        let creds = Creds {
            username: Some("u".into()),
            password: Some("p".into()),
            ..insecure()
        };
        layers(&reference(&stub, ":old"), &creds).await.unwrap();
        let seen = stub.seen();
        let refetch = seen.iter().find(|r| r.refetch()).unwrap();
        // base64("u:p")
        assert_eq!(refetch.authorization.as_deref(), Some("Basic dTpw"));
    }
}
