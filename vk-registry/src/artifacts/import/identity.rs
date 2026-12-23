//! An external mapping pairs each file's SHA-256 with the job that built it.
//! Listings show the job as legacy provenance. It confers no ownership, order or stamp.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{CiClaims, full_commit};

/// The largest mapping a request carries.
pub(crate) const MAX_IDENTITY: usize = 64 << 20;

/// One line of a mapping.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    /// From the root: the top first.
    path: String,
    sha256: String,
    project_id: u64,
    ref_type: RefType,
    #[serde(rename = "ref")]
    git_ref: String,
    sha: String,
    protected: bool,
    pipeline: u64,
    job_id: u64,
    job_name: String,
}

/// Expected SHA-256 and job by path relative to one top directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Identity {
    pub by_path: BTreeMap<String, (String, CiClaims)>,
}

/// Validate the entire JSONL mapping for `gitlab` and keep only rows for `top`.
/// A malformed row or duplicate path invalidates the mapping, even under another top.
pub(crate) fn parse(gitlab: &str, top: &str, bytes: &[u8]) -> Result<Identity> {
    if bytes.len() > MAX_IDENTITY {
        bail!("the identity mapping is larger than {MAX_IDENTITY} bytes");
    }
    if !vk_hub_proto::valid_id(gitlab) {
        bail!("{gitlab:?} is not a GitLab instance's enrollment ID");
    }
    let text = std::str::from_utf8(bytes).context("the identity mapping is not UTF-8")?;
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Identity::default();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let at = || format!("identity line {}", n + 1);
        let row: Row = serde_json::from_str(line).with_context(at)?;
        let names: Vec<&str> = row.path.split('/').collect();
        if names.len() < 2 || !names.iter().all(|n| super::super::objects::valid_name(n)) {
            bail!("{}: {:?} is not a file's path, top first", at(), row.path);
        }
        if !seen.insert(row.path.clone()) {
            bail!("{}: {:?} is named twice", at(), row.path);
        }
        if !crate::is_blob_hex(&row.sha256) {
            bail!("{}: {:?} is not a sha256", at(), row.sha256);
        }
        if !full_commit(&row.sha) || row.sha.bytes().all(|b| b == b'0') {
            bail!("{}: {:?} is not a commit", at(), row.sha);
        }
        let claims = CiClaims {
            gitlab: gitlab.to_string(),
            project_id: row.project_id,
            ref_type: Some(row.ref_type),
            git_ref: row.git_ref,
            sha: Some(row.sha),
            before_sha: None,
            protected: row.protected,
            pipeline: row.pipeline,
            source: None,
            job_id: row.job_id,
            job_name: row.job_name,
        };
        if !claims.well_formed() {
            bail!("{}: not a job's identity", at());
        }
        if names[0] == top {
            out.by_path
                .insert(names[1..].join("/"), (row.sha256, claims));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fx, go, put, req};
    use super::super::{Request, Status};
    use super::*;
    use crate::artifacts::batch::tests::{provenance_at, top};

    const GITLAB: &str = "0123456789abcdef0123456789abcdef";

    fn row(path: &str, sha256: &str) -> String {
        serde_json::json!({
            "path": path, "sha256": sha256, "project_id": 42, "ref_type": "branch",
            "ref": "main", "sha": "ab".repeat(20), "protected": true, "pipeline": 123,
            "job_id": 456, "job_name": "build-iso",
        })
        .to_string()
    }

    #[test]
    fn a_mapping_is_checked_whole() {
        let sha = "c".repeat(64);
        let ok = format!(
            "{}\n{}\n",
            row("iso/main/a.iso", &sha),
            row("other/b", &sha)
        );
        let id = parse(GITLAB, "iso", ok.as_bytes()).unwrap();
        assert_eq!(id.by_path.keys().collect::<Vec<_>>(), ["main/a.iso"]);
        assert_eq!(id.by_path["main/a.iso"].1.job_id, 456);
        for bad in [
            format!("{}\n{}", row("iso/a", &sha), row("iso/a", &sha)),
            row("iso", &sha),
            row("iso/../a", &sha),
            row("iso/a", "nope"),
            row("iso/a", &sha).replace(&"ab".repeat(20), &"0".repeat(40)),
            row("iso/a", &sha).replace("\"job_id\":456", "\"job_id\":0"),
            row("iso/a", &sha).replace("\"protected\":true", "\"protected\":true,\"extra\":1"),
        ] {
            assert!(parse(GITLAB, "iso", bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse("not an id", "iso", b"").is_err());
    }

    /// Matches retain legacy provenance. Mismatches skip the file and missing paths
    /// count as unused.
    #[test]
    fn identity_is_shown_and_trusted_for_nothing() {
        let fx = fx("identity", |_| {});
        put(&fx.src, "a.iso", b"a", 1);
        put(&fx.src, "b.iso", b"b", 1);
        put(&fx.src, "plain", b"p", 1);
        let mapping = [
            row("iso/a.iso", &crate::sha256_hex_raw(b"a")),
            row("iso/b.iso", &crate::sha256_hex_raw(b"not b")),
            row("iso/gone.iso", &crate::sha256_hex_raw(b"g")),
        ]
        .join("\n");
        let r = Request {
            identity: Some(parse(GITLAB, "iso", mapping.as_bytes()).unwrap()),
            ..req(&fx, "", "release:iso/")
        };
        let ran = go(&fx, &r);
        assert_eq!(ran.status, Status::Incomplete);
        assert_eq!(ran.line("a.iso").identity, Some(true));
        assert_eq!(ran.action("b.iso"), Some("identity-mismatch"));
        assert_eq!(ran.action("gone.iso"), Some("identity-unused"));
        assert_eq!(ran.line("plain").identity, None);
        let iso = top("iso");
        let (p, e) = provenance_at(&fx.a, &iso, "a.iso");
        assert_eq!(p.published.as_ref().map(|c| c.job_id), Some(456));
        assert_eq!(p.owner, None);
        assert_eq!((e.owner, e.order), (None, None));
        assert_eq!(
            p.sources.get("a.iso"),
            Some(&crate::artifacts::objects::Source::Legacy)
        );
        let projected = crate::artifacts::dist::listing::projection(&p, "a.iso");
        assert_eq!(projected["source"], "legacy");
        assert_eq!(projected["job_id"], 456);
        let (p, _) = provenance_at(&fx.a, &iso, "plain");
        assert_eq!(p.published, None);
        // Not re-identified once imported.
        assert_eq!(go(&fx, &r).action("a.iso"), Some("present"));
    }
}
