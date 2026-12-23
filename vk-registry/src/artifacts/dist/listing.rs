//! HTML and JSON directory listings on the distribution listener and at `/public/`
//! on the registry listener.
//!
//! Scrapers rely on these rules.
//!
//! - (a) Each entry has one `<tr>` with four nonempty `<td>` cells. The first starts
//!   with an `<img>` (directories use `/icons/folder.gif` on the distribution listener
//!   and `/public/icons/folder.gif` on the registry listener), the second with
//!   the entry's `<a>` and the fourth with the size (`-` for directories).
//!   Other rows use only `<th>`.
//! - (b) Every `href` is relative, with no scheme, leading `/`, `?` or `..` segment.
//!   Only directory links end in `/`.
//! - (c) Each line has at most one `href`.
//! - (d) `base//name` and `base/name` are equivalent. Directory requests without
//!   a trailing slash redirect to the path with one.

use std::collections::HashMap;
use std::io::Write;
use std::time::Instant;

use anyhow::Result;
use serde_json::{Map, Value, json};

use super::href_name;
use crate::artifacts::Artifacts;
use crate::artifacts::dirs::{Resolved, Walk};
use crate::artifacts::objects::{self, Entry, Kind, ObjectRef, ParsedTree, Source};
use crate::artifacts::revoke::Revocations;

/// A cooperative deadline over the work one request does under the store lock, checked
/// between units of work.
pub struct Budget {
    deadline: Instant,
}

impl Budget {
    pub fn new(limit: std::time::Duration) -> Budget {
        Budget {
            deadline: Instant::now() + limit,
        }
    }

    /// Whether the time is up.
    pub fn spent(&self) -> bool {
        Instant::now() >= self.deadline
    }

    /// A one-year budget for tests that exercise limits other than elapsed time.
    #[cfg(test)]
    pub(crate) fn unspent() -> Budget {
        Budget::new(std::time::Duration::from_secs(365 * 86_400))
    }
}

/// What enumerating a directory may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub entries: usize,
    pub text: usize,
    pub links: usize,
    pub sets: usize,
    pub rendered: usize,
}

/// Why a listing was not built.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The directory holds more than a listing shows.
    TooLarge,
    /// The resolution budget ran out.
    OutOfTime,
}

/// What a row shows of the entry it names, or of the entry a link resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shown {
    File {
        size: u64,
        sha256: String,
        mtime: Option<u64>,
        revoked: bool,
    },
    Dir {
        size: u64,
        entries: u64,
        mtime: Option<u64>,
    },
    /// A link that resolves to nothing.
    Dangling,
}

/// One entry of a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub name: String,
    /// The link's own target, for a link.
    pub target: Option<String>,
    pub shown: Shown,
    /// A top directory's current tree, in a root's listing.
    pub tree: Option<String>,
    /// The set the entry came in, for its provenance.
    pub set: Option<ObjectRef>,
    /// Listings omit unrequested, over-budget or unreadable provenance.
    /// A single entry reports an unreadable set as `Some(Null)`.
    pub provenance: Option<Value>,
}

impl Row {
    fn is_dir(&self) -> bool {
        matches!(self.shown, Shown::Dir { .. })
    }
}

/// Read `tree` shard by shard. Return `Refused::TooLarge` for excess entries, links
/// or bytes of names and link targets, and `Refused::OutOfTime` on deadline expiry.
pub fn entries_within(
    a: &Artifacts,
    tree: &ObjectRef,
    caps: &Caps,
    budget: &Budget,
) -> Result<Result<Vec<Entry>, Refused>> {
    let mut all = Vec::new();
    let (mut text, mut links) = (0usize, 0usize);
    let mut take = |entries: Vec<Entry>, all: &mut Vec<Entry>| {
        for e in entries {
            text += e.name.len();
            if let Kind::Link { target } = &e.kind {
                text += target.len();
                links += 1;
            }
            all.push(e);
            if all.len() > caps.entries || text > caps.text || links > caps.links {
                return false;
            }
        }
        true
    };
    match objects::parse_tree(&a.object(tree)?)? {
        ParsedTree::Whole(entries, _) => {
            if !take(entries, &mut all) {
                return Ok(Err(Refused::TooLarge));
            }
        }
        ParsedTree::Sharded(shards, _) => {
            for shard in shards {
                if budget.spent() {
                    return Ok(Err(Refused::OutOfTime));
                }
                let entries = objects::parse_shard(&a.object(&shard.object)?)?;
                if !take(entries, &mut all) {
                    return Ok(Err(Refused::TooLarge));
                }
            }
        }
    }
    Ok(Ok(all))
}

/// What a link entry `name` of the directory at `dir` (names from `base`) shows: what a GET
/// of it answers, its walk spending the hops the directory's own path spent.
fn link_shown(
    a: &Artifacts,
    base: &ObjectRef,
    dir: &[String],
    name: &str,
    rev: &Revocations,
) -> Result<Shown> {
    let path: Vec<&str> = dir.iter().map(String::as_str).chain([name]).collect();
    Ok(match a.walk(base, &path.join("/"))? {
        Walk::Found(Resolved::File(e), _) => file_shown(&e, rev),
        Walk::Found(Resolved::Dir(tree), names) => match a.entry_at(base, &names)? {
            Some(e) => dir_shown(&e),
            // The top itself: its totals, and no date.
            None => {
                let totals = match objects::parse_tree(&a.object(&tree)?)? {
                    ParsedTree::Whole(_, t) | ParsedTree::Sharded(_, t) => t,
                };
                Shown::Dir {
                    size: totals.size,
                    entries: totals.entries,
                    mtime: None,
                }
            }
        },
        Walk::Missing | Walk::Escapes => Shown::Dangling,
    })
}

fn file_shown(e: &Entry, rev: &Revocations) -> Shown {
    match &e.kind {
        Kind::File(info) => Shown::File {
            size: info.size,
            sha256: info.sha256.clone(),
            mtime: Some(e.mtime),
            revoked: rev.revoked(&info.sha256),
        },
        _ => Shown::Dangling,
    }
}

fn dir_shown(e: &Entry) -> Shown {
    match &e.kind {
        Kind::Dir(t) => Shown::Dir {
            size: t.size,
            entries: t.entries,
            mtime: Some(e.mtime),
        },
        _ => Shown::Dangling,
    }
}

/// The row of `entry`, an entry of the directory at `dir` (names from `base`).
pub fn row_of(
    a: &Artifacts,
    base: &ObjectRef,
    dir: &[String],
    entry: &Entry,
    rev: &Revocations,
) -> Result<Row> {
    let (target, shown) = match &entry.kind {
        Kind::File(_) => (None, file_shown(entry, rev)),
        Kind::Dir(_) => (None, dir_shown(entry)),
        Kind::Link { target } => (
            Some(target.clone()),
            link_shown(a, base, dir, &entry.name, rev)?,
        ),
    };
    let set = (!matches!(entry.kind, Kind::Dir(_))).then(|| entry.set.clone());
    Ok(Row {
        name: entry.name.clone(),
        target,
        shown,
        tree: None,
        set,
        provenance: None,
    })
}

/// Resolve links from `asked` relative to `base` so the same hops count as for a GET.
/// Sets identify entries by their resolved parent path `stored`. When requested,
/// read provenance for the first `caps.sets` sets and flag any remaining sets.
/// The listing must fit `caps` and `budget`.
#[allow(clippy::too_many_arguments)]
pub fn rows(
    a: &Artifacts,
    base: &ObjectRef,
    asked: &[String],
    stored: &[String],
    tree: &ObjectRef,
    caps: &Caps,
    budget: &Budget,
    provenance: bool,
) -> Result<Result<(Vec<Row>, bool), Refused>> {
    let entries = match entries_within(a, tree, caps, budget)? {
        Ok(e) => e,
        Err(r) => return Ok(Err(r)),
    };
    let rev = a.revocations()?;
    let mut rows = Vec::with_capacity(entries.len());
    for e in &entries {
        if budget.spent() {
            return Ok(Err(Refused::OutOfTime));
        }
        rows.push(row_of(a, base, asked, e, &rev)?);
    }
    let mut partial = false;
    if provenance {
        // Each set parsed once, the rows it names filled, then dropped: one expanded set in
        // memory at a time.
        let mut order: Vec<&ObjectRef> = Vec::new();
        let mut of_set: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, r) in rows.iter().enumerate() {
            if let Some(set) = &r.set {
                let rows = of_set.entry(set.digest.clone()).or_default();
                if rows.is_empty() {
                    order.push(set);
                }
                rows.push(i);
            }
        }
        let order: Vec<ObjectRef> = order.into_iter().cloned().collect();
        partial = order.len() > caps.sets;
        for set in order.iter().take(caps.sets) {
            if budget.spent() {
                return Ok(Err(Refused::OutOfTime));
            }
            let read = provenance_of(a, set);
            for &i in &of_set[&set.digest] {
                let path: Vec<&str> = stored
                    .iter()
                    .map(String::as_str)
                    .chain([rows[i].name.as_str()])
                    .collect();
                rows[i].provenance = Some(match &read {
                    Some(p) => projection(p, &path.join("/")),
                    None => Value::Null,
                });
            }
        }
        for r in &mut rows {
            // Omit provenance for unreadable sets.
            if r.provenance == Some(Value::Null) {
                r.provenance = None;
            }
        }
    }
    Ok(Ok((rows, partial)))
}

/// The provenance of `set`, `None` for one that cannot be read.
pub fn provenance_of(a: &Artifacts, set: &ObjectRef) -> Option<objects::Provenance> {
    let config = objects::parse_set(&a.object(set).ok()?).ok()?;
    let config = ObjectRef {
        media_type: objects::SET_CONFIG.to_string(),
        digest: config,
        size: 0,
    };
    objects::parse_provenance(&a.object(&config).ok()?).ok()
}

/// What a listing says of where the entry at `path` (from the top) came from: who published
/// it and from what, nothing more.
pub fn projection(p: &objects::Provenance, path: &str) -> Value {
    let Some(c) = &p.published else {
        return json!({ "source": "legacy" });
    };
    let mut out = Map::new();
    out.insert("gitlab".into(), json!(c.gitlab));
    out.insert("project_id".into(), json!(c.project_id));
    if let Some(t) = c.ref_type {
        let t = match t {
            vk_hub_proto::job::RefType::Branch => "branch",
            vk_hub_proto::job::RefType::Tag => "tag",
        };
        out.insert("ref_type".into(), json!(t));
    }
    out.insert("ref".into(), json!(c.git_ref));
    if let Some(sha) = &c.sha {
        out.insert("sha".into(), json!(sha));
    }
    out.insert("protected".into(), json!(c.protected));
    out.insert("pipeline".into(), json!(c.pipeline));
    out.insert("job_id".into(), json!(c.job_id));
    out.insert("job_name".into(), json!(c.job_name));
    match p.sources.get(path) {
        Some(Source::Writer) => {
            out.insert("source".into(), json!("writer"));
        }
        Some(Source::Export { promotion, .. }) => {
            out.insert("source".into(), json!("export"));
            out.insert("promoted".into(), json!(promotion.is_some()));
        }
        Some(Source::Legacy) => {
            out.insert("source".into(), json!("legacy"));
        }
        None => {}
    }
    Value::Object(out)
}

/// `secs` since the epoch as UTC `(year, month, day, hour, minute, second)`.
fn utc(secs: u64) -> (i64, u64, u64, u64, u64, u64) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u64;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u64;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day, rem / 3600, rem % 3600 / 60, rem % 60)
}

/// RFC 3339, UTC: `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339(secs: u64) -> String {
    let (y, mo, d, h, mi, s) = utc(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// A listing's date: `YYYY-MM-DD HH:MM`, UTC.
fn listed_date(secs: u64) -> String {
    let (y, mo, d, h, mi, _) = utc(secs);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}")
}

/// A JSON row.
pub fn row_json(r: &Row, provenance: bool) -> Value {
    let mut o = Map::new();
    o.insert("name".into(), json!(r.name));
    let shown = |o: &mut Map<String, Value>| match &r.shown {
        Shown::File {
            size,
            sha256,
            mtime,
            revoked,
        } => {
            o.insert("size".into(), json!(size));
            o.insert("sha256".into(), json!(sha256));
            if let Some(m) = mtime {
                o.insert("mtime".into(), json!(m));
                o.insert("date".into(), json!(rfc3339(*m)));
            }
            if *revoked {
                o.insert("revoked".into(), json!(true));
            }
        }
        Shown::Dir {
            size,
            entries,
            mtime,
        } => {
            o.insert("size".into(), json!(size));
            o.insert("entries".into(), json!(entries));
            if let Some(m) = mtime {
                o.insert("mtime".into(), json!(m));
                o.insert("date".into(), json!(rfc3339(*m)));
            }
        }
        Shown::Dangling => {
            o.insert("dangling".into(), json!(true));
        }
    };
    match &r.target {
        Some(target) => {
            o.insert("kind".into(), json!("link"));
            o.insert("target".into(), json!(target));
            match r.shown {
                Shown::File { .. } => {
                    o.insert("resolved".into(), json!("file"));
                }
                Shown::Dir { .. } => {
                    o.insert("resolved".into(), json!("dir"));
                }
                Shown::Dangling => {}
            }
        }
        None => {
            let kind = if r.is_dir() { "dir" } else { "file" };
            o.insert("kind".into(), json!(kind));
        }
    }
    shown(&mut o);
    if let Some(tree) = &r.tree {
        o.insert("tree".into(), json!(tree));
    }
    if provenance && let Some(p) = &r.provenance {
        o.insert("provenance".into(), p.clone());
    }
    Value::Object(o)
}

/// Bytes written past a cap: an error, so rendering stops as soon as it passes it.
struct Capped {
    out: Vec<u8>,
    cap: usize,
}

impl Write for Capped {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.out.len() + buf.len() > self.cap {
            return Err(std::io::Error::other("past the listing's cap"));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Encode `head` and `entries` in one JSON object of at most `cap` bytes.
pub fn json_listing(
    head: Map<String, Value>,
    rows: &[Row],
    provenance: bool,
    cap: usize,
) -> Option<Vec<u8>> {
    let mut o = head;
    o.insert(
        "entries".into(),
        Value::Array(rows.iter().map(|r| row_json(r, provenance)).collect()),
    );
    let mut w = Capped {
        out: Vec::new(),
        cap,
    };
    serde_json::to_writer(&mut w, &Value::Object(o)).ok()?;
    Some(w.out)
}

/// Encode `head` and the names of `rows`, each a directory, in one JSON object of at most
/// `cap` bytes.
pub fn json_names(head: Map<String, Value>, rows: &[Row], cap: usize) -> Option<Vec<u8>> {
    let mut o = head;
    o.insert(
        "entries".into(),
        Value::Array(
            rows.iter()
                .map(|r| json!({ "name": r.name, "kind": "dir" }))
                .collect(),
        ),
    );
    let mut w = Capped {
        out: Vec::new(),
        cap,
    };
    serde_json::to_writer(&mut w, &Value::Object(o)).ok()?;
    Some(w.out)
}

/// List `rows` under the pre-escaped heading `shown`, omitting dangling links.
/// The HTML page uses icons from `{base}/icons/` and fits in `cap` bytes.
pub fn html_listing(shown: &str, base: &str, rows: &[Row], cap: usize) -> Option<Vec<u8>> {
    let mut w = Capped {
        out: Vec::new(),
        cap,
    };
    write!(
        w,
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html>\n <head>\n  \
         <title>Index of {shown}</title>\n </head>\n <body>\n<h1>Index of {shown}</h1>\n\
         <table>\n<tr><th>&nbsp;</th><th>Name</th><th>Last modified</th><th>Size</th></tr>\n\
         <tr><th colspan=\"4\"><hr></th></tr>\n"
    )
    .ok()?;
    for r in rows {
        let text = crate::html_escape(&r.name);
        let href = href_name(&r.name);
        let date = |m: &Option<u64>| m.map_or_else(|| "&nbsp;".to_string(), listed_date);
        match &r.shown {
            Shown::Dir { mtime, .. } => writeln!(
                w,
                "<tr><td valign=\"top\"><img src=\"{base}/icons/folder.gif\" alt=\"[DIR]\"></td>\
                 <td><a href=\"{href}/\">{text}/</a></td><td align=\"right\">{}</td>\
                 <td align=\"right\">  - </td></tr>",
                date(mtime)
            ),
            Shown::File { size, mtime, .. } => writeln!(
                w,
                "<tr><td valign=\"top\"><img src=\"{base}/icons/unknown.gif\" alt=\"[   ]\"></td>\
                 <td><a href=\"{href}\">{text}</a></td><td align=\"right\">{}</td>\
                 <td align=\"right\">{size}</td></tr>",
                date(mtime)
            ),
            Shown::Dangling => Ok(()),
        }
        .ok()?;
    }
    write!(
        w,
        "<tr><th colspan=\"4\"><hr></th></tr>\n</table>\n</body></html>\n"
    )
    .ok()?;
    Some(w.out)
}

/// A directory's representations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rep {
    Html,
    Json,
    DirInfo,
}

/// RFC 9110 `qvalue` allows up to three decimal places, all zero for `1`.
fn qvalue(v: &str) -> Option<f32> {
    let (int, frac) = v.split_once('.').unwrap_or((v, ""));
    let ok = frac.len() <= 3
        && frac.bytes().all(|b| b.is_ascii_digit())
        && match int {
            "0" => true,
            "1" => frac.bytes().all(|b| b == b'0'),
            _ => false,
        };
    ok.then(|| v.parse().ok()).flatten()
}

fn accepted<'a>(values: impl Iterator<Item = &'a str>) -> Vec<(String, f32)> {
    let mut out = Vec::new();
    for value in values {
        for item in value.split(',') {
            let mut parts = item.split(';');
            let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            if media.is_empty() {
                continue;
            }
            let mut q = 1.0f32;
            for p in parts {
                if let Some((k, v)) = p.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    q = qvalue(v.trim()).unwrap_or(0.0);
                }
            }
            out.push((media, q));
        }
    }
    out
}

/// Directory info (when offered) and JSON require explicit media types. HTML uses
/// its most specific match, including wildcards. The highest positive `q` wins.
/// Ties favour directory info, then JSON, then HTML. Fall back to HTML if none qualify.
pub fn representation<'a>(values: impl Iterator<Item = &'a str>, dir_info_ok: bool) -> Rep {
    let items = accepted(values);
    let q_of = |ranges: &[&str]| -> Option<f32> {
        ranges
            .iter()
            .find_map(|r| items.iter().find(|(m, _)| m == r).map(|(_, q)| *q))
    };
    let mut candidates = Vec::new();
    if dir_info_ok {
        candidates.push((Rep::DirInfo, q_of(&[super::DIR_INFO])));
    }
    candidates.push((Rep::Json, q_of(&["application/json"])));
    candidates.push((Rep::Html, q_of(&["text/html", "text/*", "*/*"])));
    let mut best: Option<(Rep, f32)> = None;
    for (rep, q) in candidates {
        if let Some(q) = q
            && q > 0.0
            && best.is_none_or(|(_, b)| q > b)
        {
            best = Some((rep, q));
        }
    }
    best.map_or(Rep::Html, |(rep, _)| rep)
}

/// Whether the `Accept` field values name entry info with `q > 0`: a wildcard never does.
pub fn wants_entry_info<'a>(values: impl Iterator<Item = &'a str>) -> bool {
    accepted(values)
        .iter()
        .any(|(m, q)| m == super::ENTRY_INFO && *q > 0.0)
}

/// The names under publication root `root` that may be top directories, in byte order:
/// refused past `caps`' entries or text, counted while the directory is read, or `budget`.
pub fn tops_of(
    a: &Artifacts,
    root: &str,
    caps: &Caps,
    budget: &Budget,
) -> Result<Result<Vec<String>, Refused>> {
    let dir = match a
        .store()
        .root
        .dir(&std::path::Path::new("repos/publish").join(root))
    {
        Ok(dir) => dir,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Ok(Vec::new())),
        Err(e) => return Err(e.into()),
    };
    let (mut names, mut text) = (Vec::new(), 0usize);
    for e in dir.entries()? {
        if budget.spent() {
            return Ok(Err(Refused::OutOfTime));
        }
        let e = e?;
        if e.kind() != vk_fs::Kind::Dir {
            continue;
        }
        let Ok(name) = e.into_name().into_string() else {
            continue;
        };
        text += name.len();
        names.push(name);
        if names.len() > caps.entries || text > caps.text {
            return Ok(Err(Refused::TooLarge));
        }
    }
    names.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(Ok(names))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifacts::dirs::Txn;
    use crate::artifacts::dirs::tests::{file, open, provenance, publish, set};

    const SHA8: &str = "abcdef12";
    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Names a listing must escape, each a file.
    fn odd_names() -> Vec<String> {
        [
            "a&b", "<script>", "\"q\"", "it's", "a b", "a:b", "é", "100%", "x+y~z", "a?b#c",
        ]
        .into_iter()
        .map(str::to_string)
        .chain([format!("@sha256:{HEX}")])
        .collect()
    }

    fn link(txn: &Txn<'_>, name: &str, target: &str, set: &ObjectRef) -> Entry {
        Entry {
            name: name.into(),
            kind: Kind::Link {
                target: target.into(),
            },
            object: txn.put_link(target).unwrap(),
            mode: 0o777,
            mtime: 1_700_000_000,
            set: set.clone(),
            owner: None,
            order: None,
            origin: None,
        }
    }

    fn subdir(txn: &Txn<'_>, name: &str, entries: Vec<Entry>, set: &ObjectRef) -> Entry {
        let t = txn.put_tree(&objects::tree(entries).unwrap()).unwrap();
        t.entry(name, 0o755, 1_700_000_000, set.clone())
    }

    /// A product's ISO directory: builds of several commits, `latest.iso` and a dangling
    /// link, flat `others/` and `scheduled/` buckets, a directory named `a..b`, names to
    /// escape, and a chain of eight links to `others`, in which `x` links to `o.iso`.
    fn fixture(tag: &str) -> (Artifacts, ObjectRef) {
        let a = open(tag);
        let dir = publish("iso");
        let txn = a.begin(&dir).unwrap();
        let isos = [
            format!("product-1.0-{SHA8}.iso"),
            format!("product-1.1-{SHA8}.iso"),
            "product-1.1-12345678.iso".to_string(),
            format!("other-1.1-{SHA8}.txt"),
        ];
        let odd = odd_names();
        let mut paths: Vec<String> = isos.iter().chain(&odd).cloned().collect();
        paths.extend(
            [
                "empty",
                "latest.iso",
                "gone",
                "others",
                "scheduled",
                "a..b",
                "h1",
                "h2",
                "h3",
                "h4",
                "h5",
                "h6",
                "h7",
                "h8",
            ]
            .map(str::to_string),
        );
        let set = set(&txn, &paths.iter().map(String::as_str).collect::<Vec<_>>());
        drop(txn);
        let mut entries: Vec<Entry> = isos
            .iter()
            .chain(&odd)
            .map(|n| file(&a, n, n.as_bytes(), &set))
            .collect();
        entries.push(file(&a, "empty", b"", &set));
        let o = file(&a, "o.iso", b"o", &set);
        let s = file(&a, "s.iso", b"s", &set);
        let inner = file(&a, "f", b"f", &set);
        let txn = a.begin(&dir).unwrap();
        let x = link(&txn, "x", "o.iso", &set);
        entries.push(subdir(&txn, "others", vec![o, x], &set));
        entries.push(subdir(&txn, "scheduled", vec![s], &set));
        entries.push(subdir(&txn, "a..b", vec![inner], &set));
        entries.push(link(
            &txn,
            "latest.iso",
            &format!("product-1.1-{SHA8}.iso"),
            &set,
        ));
        entries.push(link(&txn, "gone", "nope", &set));
        for i in 1..8 {
            entries.push(link(&txn, &format!("h{i}"), &format!("h{}", i + 1), &set));
        }
        entries.push(link(&txn, "h8", "others", &set));
        let tree = txn.put_tree(&objects::tree(entries).unwrap()).unwrap();
        let root = tree.root().clone();
        txn.commit(&tree, objects::Retention::Keep, None, false, 0)
            .unwrap();
        (a, root)
    }

    fn caps() -> Caps {
        Caps {
            entries: super::super::MAX_LISTED,
            text: super::super::MAX_LISTED_TEXT,
            links: super::super::MAX_LISTED_LINKS,
            sets: super::super::MAX_LISTED_SETS,
            rendered: super::super::MAX_LISTING,
        }
    }

    fn listed(
        a: &Artifacts,
        base: &ObjectRef,
        asked: &[&str],
        provenance: bool,
    ) -> (Vec<Row>, bool) {
        let asked: Vec<String> = asked.iter().map(|s| s.to_string()).collect();
        let (tree, stored) = match a.walk(base, &asked.join("/")).unwrap() {
            Walk::Found(Resolved::Dir(t), names) => (t, names),
            other => panic!("{other:?}"),
        };
        let budget = Budget::unspent();
        rows(
            a,
            base,
            &asked,
            &stored,
            &tree,
            &caps(),
            &budget,
            provenance,
        )
        .unwrap()
        .unwrap()
    }

    fn page(tag: &str) -> (Vec<Row>, String) {
        let (a, base) = fixture(tag);
        let (rows, _) = listed(&a, &base, &[], false);
        let html = html_listing("/release/iso", "", &rows, caps().rendered).unwrap();
        (rows, String::from_utf8(html).unwrap())
    }

    /// The `href` values of `line`, in order.
    fn hrefs(line: &str) -> Vec<&str> {
        line.split("href=\"")
            .skip(1)
            .map(|rest| &rest[..rest.find('"').unwrap()])
            .collect()
    }

    #[test]
    fn a_listing_has_one_row_a_line_of_four_cells() {
        let (rows, html) = page("listing-rows");
        let mut seen = 0;
        for line in html.lines().filter(|l| l.starts_with("<tr><td")) {
            seen += 1;
            let inner = line
                .strip_prefix("<tr>")
                .unwrap()
                .strip_suffix("</tr>")
                .unwrap();
            let cells: Vec<&str> = inner.split("</td>").filter(|c| !c.is_empty()).collect();
            assert_eq!(cells.len(), 4, "{line}");
            let content = |c: &str| {
                assert!(c.starts_with("<td"), "{line}");
                c[c.find('>').unwrap() + 1..].to_string()
            };
            let cells: Vec<String> = cells.iter().map(|c| content(c)).collect();
            assert!(cells.iter().all(|c| !c.trim().is_empty()), "{line}");
            assert!(cells[0].starts_with("<img "), "{line}");
            assert!(cells[1].starts_with("<a href=\""), "{line}");
            let dir = hrefs(line)[0].ends_with('/');
            assert_eq!(
                cells[0].starts_with("<img src=\"/icons/folder.gif\""),
                dir,
                "{line}"
            );
            assert_eq!(cells[3].trim() == "-", dir, "{line}");
        }
        // every row but the dangling link's, which HTML does not show
        let dangling = rows.iter().filter(|r| r.shown == Shown::Dangling).count();
        assert_eq!(seen, rows.len() - dangling);
        assert!(dangling >= 1);
        // only entry rows use <td>
        for line in html
            .lines()
            .filter(|l| l.starts_with("<tr>") && !l.starts_with("<tr><td"))
        {
            assert!(!line.contains("<td"), "{line}");
        }
        // and no element a page could act on
        for banned in ["<script", "<style", " on"] {
            assert!(!html.contains(banned), "{banned}");
        }
    }

    #[test]
    fn every_href_is_relative_and_marks_directories() {
        let (rows, html) = page("listing-hrefs");
        let mut all = Vec::new();
        for line in html.lines() {
            let found = hrefs(line);
            // (c) one href a line at most
            assert!(found.len() <= 1, "{line}");
            for h in found {
                assert!(
                    !h.starts_with('/') && !h.contains('?') && !h.contains(':'),
                    "{h}"
                );
                assert!(h.split('/').all(|seg| seg != ".."), "{h}");
                let text = &line[line.find("\">").unwrap() + 2..line.find("</a>").unwrap()];
                assert_eq!(h.ends_with('/'), text.ends_with('/'), "{line}");
                all.push(h.to_string());
            }
        }
        assert!(all.contains(&"a..b/".to_string()));
        for r in rows.iter().filter(|r| r.shown != Shown::Dangling) {
            let want = format!(
                "{}{}",
                super::super::href_name(&r.name),
                if r.is_dir() { "/" } else { "" }
            );
            assert!(all.contains(&want), "{want}");
        }
    }

    #[test]
    fn no_line_holds_two_hrefs() {
        let (_, html) = page("listing-lines");
        assert!(html.lines().all(|l| l.matches("href=").count() <= 1));
    }

    /// The usual ways of finding a build in a page: a greedy match on its commit, first or
    /// last of the sorted matches, and a pattern of its name: each finds exactly the
    /// expected name, never a string spanning two rows.
    #[test]
    fn a_listing_is_found_by_the_usual_greps() {
        let (_, html) = page("listing-greps");
        // href=".*<sha8>[^"]*\.iso": per line, as grep works, greedy within it
        let greedy: Vec<&str> = html
            .lines()
            .filter_map(|l| {
                let start = l.find("href=\"")?;
                let end = l.rfind(".iso\"")?;
                let m = &l[start + 6..end + 4];
                (m.contains(SHA8) && !m[m.find(SHA8).unwrap()..].contains('"')).then_some(m)
            })
            .collect();
        assert_eq!(
            greedy.first(),
            Some(&format!("product-1.0-{SHA8}.iso").as_str())
        );
        let mut sorted = greedy.clone();
        sorted.sort();
        assert_eq!(
            sorted.last(),
            Some(&format!("product-1.1-{SHA8}.iso").as_str())
        );
        assert_eq!(greedy.len(), 2);
        // href="product-[^"]*-<sha8>\.iso"
        let named: Vec<&str> = html
            .lines()
            .flat_map(hrefs)
            .filter(|h| h.starts_with("product-") && h.ends_with(&format!("-{SHA8}.iso")))
            .collect();
        assert_eq!(named.len(), 2);
    }

    #[test]
    fn a_name_is_rebuilt_from_its_text() {
        let (rows, html) = page("listing-text");
        let plain = |n: &str| {
            n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+~-".contains(&b))
        };
        for r in rows.iter().filter(|r| r.shown != Shown::Dangling) {
            let href = super::super::href_name(&r.name);
            if plain(&r.name) {
                assert_eq!(href, r.name);
                assert!(html.contains(&format!(
                    "\">{}{}</a>",
                    r.name,
                    if r.is_dir() { "/" } else { "" }
                )));
            } else {
                assert_ne!(href, r.name);
                assert_eq!(
                    crate::artifacts::routes::path_decode(&href).as_deref(),
                    Some(r.name.as_str())
                );
            }
        }
    }

    #[test]
    fn a_listing_escapes_names() {
        let (_, html) = page("listing-escapes");
        for name in odd_names().iter().map(String::as_str).chain(["a..b"]) {
            let text = crate::html_escape(name);
            let href = super::super::href_name(name);
            assert!(html.contains(&format!("<a href=\"{href}")), "{name}");
            assert!(html.contains(&text), "{name}");
            // what is requested by the href is the name, even one shaped as a selector
            let target = super::super::parse(&format!("/release/iso/{href}")).unwrap();
            match target {
                super::super::Target::Path {
                    names, snapshot, ..
                } => {
                    assert_eq!((names, snapshot), (vec![name.to_string()], None), "{name}");
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(!html.contains("<script>"));
    }

    #[test]
    fn a_link_lists_as_what_it_resolves_to() {
        let (a, base) = fixture("listing-links");
        let (rows, _) = listed(&a, &base, &[], false);
        let row = |n: &str| rows.iter().find(|r| r.name == n).unwrap().clone();
        let latest = row("latest.iso");
        let target = row(&format!("product-1.1-{SHA8}.iso"));
        assert_eq!(latest.shown, target.shown);
        assert_eq!(
            latest.target.as_deref(),
            Some(format!("product-1.1-{SHA8}.iso").as_str())
        );
        assert!(matches!(row("h8").shown, Shown::Dir { .. }));
        assert!(matches!(row("others").shown, Shown::Dir { entries: 2, .. }));
    }

    #[test]
    fn a_dangling_link_is_listed_in_json_only() {
        let (a, base) = fixture("listing-dangling");
        let (rows, _) = listed(&a, &base, &[], true);
        let html = String::from_utf8(html_listing("/x", "", &rows, usize::MAX).unwrap()).unwrap();
        assert!(!html.contains("gone"));
        let json: Value =
            serde_json::from_slice(&json_listing(Map::new(), &rows, true, usize::MAX).unwrap())
                .unwrap();
        let gone = json["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "gone")
            .unwrap();
        assert_eq!(gone["kind"], "link");
        assert_eq!(gone["dangling"], true);
        assert_eq!(gone["target"], "nope");
        assert!(gone.get("size").is_none());
    }

    /// A directory reached through eight links lists a link of its own as a GET of it
    /// answers: a ninth hop leads nowhere.
    #[test]
    fn a_listing_spends_the_hops_of_its_path() {
        let (a, base) = fixture("listing-hops");
        let (rows, _) = listed(&a, &base, &["h1"], false);
        let x = rows.iter().find(|r| r.name == "x").unwrap();
        assert_eq!(x.shown, Shown::Dangling);
        let (rows, _) = listed(&a, &base, &["others"], false);
        let x = rows.iter().find(|r| r.name == "x").unwrap();
        assert!(matches!(x.shown, Shown::File { size: 1, .. }));
    }

    #[test]
    fn a_json_listing_tells_where_entries_came_from() {
        let a = open("listing-provenance");
        let dir = publish("iso");
        let txn = a.begin(&dir).unwrap();
        let writer = set(&txn, &["w"]);
        let mut exported = provenance(&["e", "p"]);
        let sealer = Box::new(crate::artifacts::dirs::tests::job());
        let export = |promotion| Source::Export {
            id: "x".into(),
            tree: format!("sha256:{HEX}"),
            sealer: sealer.clone(),
            promotion,
        };
        exported.sources.insert("e".into(), export(None));
        exported.sources.insert(
            "p".into(),
            export(Some(objects::Promotion {
                ticket: "t".into(),
                source_pipeline: 1,
                redeeming_pipeline: 2,
            })),
        );
        let exported = txn.put_sets(&exported).unwrap().of("e").unwrap().clone();
        let legacy = txn
            .put_sets(&objects::Provenance {
                published: None,
                owner: None,
                sources: [("l".to_string(), Source::Legacy)].into(),
            })
            .unwrap()
            .of("l")
            .unwrap()
            .clone();
        drop(txn);
        let w = file(&a, "w", b"w", &writer);
        let entries = vec![
            w,
            file(&a, "e", b"e", &exported),
            file(&a, "p", b"p", &exported),
            file(&a, "l", b"l", &legacy),
        ];
        let txn = a.begin(&dir).unwrap();
        let tree = txn.put_tree(&objects::tree(entries).unwrap()).unwrap();
        let base = tree.root().clone();
        txn.commit(&tree, objects::Retention::Keep, None, false, 0)
            .unwrap();
        let (rows, partial) = listed(&a, &base, &[], true);
        assert!(!partial);
        let p = |n: &str| {
            rows.iter()
                .find(|r| r.name == n)
                .unwrap()
                .provenance
                .clone()
        };
        let w = p("w").unwrap();
        assert_eq!(
            (w["source"].as_str(), w["ref"].as_str()),
            (Some("writer"), Some("main"))
        );
        assert_eq!(w["project_id"], 7);
        assert!(w.get("before_sha").is_none() && w.get("owner").is_none());
        assert_eq!(p("e").unwrap()["source"], "export");
        assert_eq!(p("e").unwrap()["promoted"], false);
        assert_eq!(p("p").unwrap()["promoted"], true);
        assert!(p("p").unwrap().get("ticket").is_none());
        assert_eq!(p("l").unwrap(), json!({ "source": "legacy" }));
        // past the set budget, rows go without and the listing says so
        let budget = Budget::unspent();
        let few = Caps { sets: 2, ..caps() };
        let (few_rows, partial) = super::rows(&a, &base, &[], &[], &base, &few, &budget, true)
            .unwrap()
            .unwrap();
        assert!(partial);
        assert_eq!(
            few_rows.iter().filter(|r| r.provenance.is_some()).count(),
            3
        );
    }

    #[test]
    fn a_listing_past_its_budget_is_refused() {
        let (a, base) = fixture("listing-budget");
        let budget = Budget::unspent();
        let n = objects::parse_tree(&a.object(&base).unwrap()).unwrap();
        let count = match n {
            ParsedTree::Whole(e, _) => e.len(),
            ParsedTree::Sharded(..) => unreachable!(),
        };
        for (caps, why) in [
            (
                Caps {
                    entries: count - 1,
                    ..caps()
                },
                "entries",
            ),
            (Caps { text: 64, ..caps() }, "text"),
            (Caps { links: 3, ..caps() }, "links"),
        ] {
            assert_eq!(
                rows(&a, &base, &[], &[], &base, &caps, &budget, false).unwrap(),
                Err(Refused::TooLarge),
                "{why}"
            );
        }
        let (rows_all, _) = listed(&a, &base, &[], false);
        assert!(html_listing("/x", "", &rows_all, 1024).is_none());
        assert!(json_listing(Map::new(), &rows_all, false, 1024).is_none());
        // a sharded tree stops at the shard that passes the cap
        let big: Vec<Entry> = {
            let dir = publish("big");
            let txn = a.begin(&dir).unwrap();
            let s = set(&txn, &["n"]);
            drop(txn);
            let one = file(&a, "n", b"n", &s);
            (0..20_000)
                .map(|i| Entry {
                    name: format!("{i:06}-{}", "n".repeat(40)),
                    ..one.clone()
                })
                .collect()
        };
        let dir = publish("big");
        let txn = a.begin(&dir).unwrap();
        let tree = txn.put_tree(&objects::tree(big).unwrap()).unwrap();
        let big = tree.root().clone();
        drop(txn);
        assert!(matches!(
            objects::parse_tree(&a.object(&big).unwrap()).unwrap(),
            ParsedTree::Sharded(..)
        ));
        let small = Caps {
            entries: 100,
            ..caps()
        };
        assert_eq!(
            entries_within(&a, &big, &small, &budget).unwrap(),
            Err(Refused::TooLarge)
        );
        assert_eq!(
            entries_within(&a, &big, &caps(), &budget)
                .unwrap()
                .unwrap()
                .len(),
            20_000
        );
    }

    #[test]
    fn a_slow_listing_gives_up() {
        let (a, base) = fixture("listing-slow");
        let spent = Budget::new(std::time::Duration::ZERO);
        assert_eq!(
            rows(&a, &base, &[], &[], &base, &caps(), &spent, false).unwrap(),
            Err(Refused::OutOfTime)
        );
    }

    #[test]
    fn a_date_is_utc() {
        for (secs, want) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_796_981_400, "2026-12-11T09:30:00Z"),
            (4_102_444_799, "2099-12-31T23:59:59Z"),
        ] {
            assert_eq!(rfc3339(secs), want, "{secs}");
        }
        assert_eq!(listed_date(1_796_981_400), "2026-12-11 09:30");
    }

    #[test]
    fn an_accept_header_chooses_the_representation() {
        use Rep::*;
        let dir = super::super::DIR_INFO;
        let both = format!("{dir}, application/json;q=0.9");
        for (fields, dir_info_ok, want) in [
            (&[][..], false, Html),
            (&["*/*"], false, Html),
            (&["application/json"], false, Json),
            (&["application/json;q=0"], false, Html),
            (&["text/html, application/json;q=0.9"], false, Html),
            (&["application/json, text/html;q=0.5"], false, Json),
            (&["application/json;q=0.5, text/html;q=0.5"], false, Json),
            (&[dir], true, DirInfo),
            (&[dir], false, Html),
            (&[both.as_str()], true, DirInfo),
            (&["text/html;q=0.1", "application/json"], false, Json),
            (&["image/png"], false, Html),
            (&["application/json;q=x"], false, Html),
            (&["application/json;q=1e0"], false, Html),
            (&["application/json;q=0.0001"], false, Html),
            (&["application/json;q=1.001"], false, Html),
            (&["application/json;q=1.000"], false, Json),
            (&["application/json;q=0.001"], false, Json),
            (&["APPLICATION/JSON"], false, Json),
        ] {
            assert_eq!(
                representation(fields.iter().copied(), dir_info_ok),
                want,
                "{fields:?} {dir_info_ok}"
            );
        }
        let entry = super::super::ENTRY_INFO;
        assert!(wants_entry_info([entry].into_iter()));
        assert!(!wants_entry_info(
            [format!("{entry};q=0").as_str()].into_iter()
        ));
        assert!(!wants_entry_info(["*/*", "application/*"].into_iter()));
    }
}
