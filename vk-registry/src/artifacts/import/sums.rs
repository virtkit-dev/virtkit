//! Check additions against `sha256sum` output (`*.sha256sum`, `*.sha256`, `SHA256SUMS`)
//! beside or above them in the candidate tree. A mismatch withholds the checksum file,
//! the files and links its lines name or traverse, and their `.sig` files for this run.
//! An unrecognized checksum file withholds the same bundle for paths it may name.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;

use super::{Class, Line, PKind, Run, View, Walked};
use crate::digest_hex;

/// The largest checksum file read; a larger one is unrecognized. A file up to this size always
/// keeps its chunks, which are read here directly: it is given no fold.
pub(in crate::artifacts) const MAX_SUMS: u64 = 1 << 20;

/// Limit both file count and bytes. Each checksum file is read once per run, but
/// every round under the directory lock resolves its paths again.
const MAX_SUMS_FILES: usize = 16 << 10;
const MAX_SUMS_BYTES: u64 = 16 << 20;

/// Whether a file of this name may be a checksum file.
pub(super) fn is_sums_name(name: &str) -> bool {
    name.ends_with(".sha256sum") || name.ends_with(".sha256") || name == "SHA256SUMS"
}

/// The file `<name>.sha256sum` or `<name>.sha256` is named after.
fn stem(name: &str) -> Option<&str> {
    name.strip_suffix(".sha256sum")
        .or_else(|| name.strip_suffix(".sha256"))
        .filter(|s| super::super::objects::valid_name(s))
}

/// The signature file beside `path`.
fn signature(path: &[String]) -> Vec<String> {
    let mut s = path.to_vec();
    if let Some(last) = s.last_mut() {
        last.push_str(".sig");
    }
    s
}

/// What a checksum file says.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Sums {
    /// Its lines, each a sha256 (lowercase hex) and the names of the path it checks, relative
    /// to the file's directory.
    lines: Vec<(String, Vec<String>)>,
    /// For a file that is not `sha256sum` output — empty, past [`MAX_SUMS`], a line of
    /// another form, a last line cut short — what it may name.
    unrecognized: Option<Vec<Cover>>,
}

/// What an unrecognized checksum file may name, below its directory.
#[derive(Debug, PartialEq, Eq)]
enum Cover {
    Path(Vec<String>),
    /// Match this prefix against `/`-joined paths. A truncated final line may supply
    /// only part of a name. An empty prefix means the name is unknown.
    Prefix(String),
}

/// A line as `sha256sum` writes it, `<64 hex> <space or *><path>`: the sha256 and the
/// path's names.
fn strict(line: &str) -> Option<(String, Vec<String>)> {
    let (hex, rest) = (line.get(..64)?, line.get(64..)?);
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let name = rest
        .strip_prefix("  ")
        .or_else(|| rest.strip_prefix(" *"))?;
    Some((hex.to_ascii_lowercase(), names(name)?))
}

/// `path`'s names, one leading `./` dropped, if each is valid.
fn names(path: &str) -> Option<Vec<String>> {
    let path = path.strip_prefix("./").unwrap_or(path);
    let names: Vec<String> = path.split('/').map(str::to_string).collect();
    names
        .iter()
        .all(|n| super::super::objects::valid_name(n))
        .then_some(names)
}

/// The path a line of another form names, `\r` ending or not: `<64 hex>`, spaces or a `*`,
/// and the path; or BSD's `SHA256 (<path>) = <hex>`.
fn lenient(line: &str) -> Option<Vec<String>> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if let Some(rest) = line
        .get(..64)
        .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|_| line.get(64..))
        .filter(|r| r.starts_with(' '))
    {
        return names(rest.trim_start_matches([' ', '*']));
    }
    let (path, hex) = line.strip_prefix("SHA256 (")?.rsplit_once(") = ")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| names(path))
        .flatten()
}

/// What a last line with no newline may name: the start of its path.
fn cut_short(line: &str) -> Cover {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let rest = line
        .get(..64)
        .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|_| line.get(64..))
        .and_then(|r| r.strip_prefix("  ").or_else(|| r.strip_prefix(" *")));
    match rest {
        Some(name) => Cover::Prefix(name.strip_prefix("./").unwrap_or(name).to_string()),
        None => Cover::Prefix(String::new()),
    }
}

/// An unrecognized checksum file that says nothing of what it names.
fn unknown() -> Sums {
    Sums {
        lines: Vec::new(),
        unrecognized: Some(vec![Cover::Prefix(String::new())]),
    }
}

/// Require at least one nonempty line. Each nonempty line must end in a newline
/// and match `<64 hex> <space or *><path>` with a path in or below this directory.
pub(super) fn parse(bytes: &[u8]) -> Sums {
    if bytes.len() as u64 > MAX_SUMS {
        return unknown();
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return unknown();
    };
    let (body, cut) = match text.strip_suffix('\n') {
        Some(body) => (body, None),
        None => match text.rsplit_once('\n') {
            Some((body, last)) => (body, Some(last)),
            None => ("", (!text.is_empty()).then_some(text)),
        },
    };
    let mut sums = Sums::default();
    let mut covers = Vec::new();
    let mut other = false;
    for line in body.split('\n').filter(|l| !l.is_empty()) {
        if let Some((hex, names)) = strict(line) {
            covers.push(Cover::Path(names.clone()));
            sums.lines.push((hex, names));
        } else {
            other = true;
            covers.extend(lenient(line).map(Cover::Path));
        }
    }
    if let Some(last) = cut {
        other = true;
        covers.push(cut_short(last));
    }
    if sums.lines.is_empty() && !other {
        return unknown();
    }
    if other {
        // Without a recoverable name, any path may match.
        if covers.is_empty() {
            covers.push(Cover::Prefix(String::new()));
        }
        sums.unrecognized = Some(covers);
    }
    sums
}

/// Why a checksum file holds its bundle back.
enum Failing {
    /// A line: the path it names, the sha256 it wants, and what it got.
    Line(Vec<String>, String, Option<String>),
    /// It is not `sha256sum` output.
    Unrecognized,
}

/// One checksum file's lines as the run checks them.
#[derive(Default)]
struct Checked {
    /// The files and links its lines lead through and to.
    members: BTreeSet<Vec<String>>,
    /// Why it fails, if it does: the first failing line.
    failing: Option<Failing>,
}

impl Run<'_, '_> {
    /// Cache each candidate checksum file by digest. An addition can lack a blob
    /// before ingestion or after a loss the commit can retry. Return `None` in
    /// either case. A missing blob in the existing tree must fail the run to avoid
    /// adding files unchecked.
    fn sums_at(&mut self, view: &mut View<'_>, path: &[String]) -> Result<Option<Arc<Sums>>> {
        let object = match self.by_dest.get(path).map(|&i| &self.planned[i]) {
            Some(p) if p.class.adds() => match &p.ingested {
                Some(ing) => ing.object.clone(),
                None => return Ok(None),
            },
            _ => match view.entry(path)? {
                Some(e) => e.object,
                None => return Ok(None),
            },
        };
        if let Some(s) = self.sums.get(&object.digest) {
            return Ok(Some(s.clone()));
        }
        let added = self.is_add(path);
        let (info, chunks) = self.a.file(&object)?;
        let sums = if info.size > MAX_SUMS {
            unknown()
        } else {
            let mut bytes = Vec::new();
            for c in chunks {
                let blob = match digest_hex(&c.digest) {
                    Some(hex) => self.a.store.get_blob(hex)?,
                    None => None,
                };
                match blob {
                    Some(b) => bytes.extend(b),
                    None if added => return Ok(None),
                    None => anyhow::bail!(
                        "checksum file {}: chunk {} is not in the store",
                        path.join("/"),
                        c.digest
                    ),
                }
            }
            parse(&bytes)
        };
        let sums = Arc::new(sums);
        self.sums.insert(object.digest, sums.clone());
        Ok(Some(sums))
    }

    /// Read every checksum file the run stored, before the commit takes the directory's
    /// lock: the attempt then reads only those that changed in the tree since the plan.
    pub(super) fn read_added_sums(&mut self) -> Result<()> {
        let mut view = View::new(self.a, None);
        for i in 0..self.planned.len() {
            let p = &self.planned[i];
            if p.class.adds()
                && p.kind == PKind::File
                && p.dest.last().is_some_and(|n| is_sums_name(n))
            {
                let dest = p.dest.clone();
                self.sums_at(&mut view, &dest)?;
            }
        }
        Ok(())
    }

    /// The size of the file at `path` of the candidate tree, as scanned for an add.
    fn size_at(&self, view: &mut View<'_>, path: &[String]) -> Result<u64> {
        if let Some(p) = self.by_dest.get(path).map(|&i| &self.planned[i])
            && p.class.adds()
        {
            return Ok(match (&p.ingested, p.item) {
                (Some(ing), _) => ing.info.size,
                (None, Some(i)) => self.scan.items[i].stat.size,
                (None, None) => 0,
            });
        }
        Ok(match view.entry(path)?.map(|e| e.kind) {
            Some(super::Kind::File(info)) => info.size,
            _ => 0,
        })
    }

    /// The sha256 of the file at `path` of the candidate tree, if known.
    fn sha256_at(&self, view: &mut View<'_>, path: &[String]) -> Result<Option<String>> {
        if let Some(p) = self.by_dest.get(path).map(|&i| &self.planned[i])
            && p.class.adds()
        {
            return Ok(p.ingested.as_ref().map(|i| i.info.sha256.clone()));
        }
        Ok(match view.entry(path)?.map(|e| e.kind) {
            Some(super::Kind::File(info)) => Some(info.sha256),
            _ => None,
        })
    }

    fn is_add(&self, path: &[String]) -> bool {
        self.by_dest
            .get(path)
            .is_some_and(|&i| self.planned[i].class.adds())
    }

    /// Withhold bundles when additions fail a checksum or involve an unrecognized
    /// checksum file. Record orphan lines. Return whether any addition was withheld
    /// or why the checksum limits ruled out the run.
    pub(super) fn drop_unverified(
        &mut self,
        view: &mut View<'_>,
    ) -> Result<std::result::Result<bool, String>> {
        self.orphans.clear();
        if self.req.no_verify {
            return Ok(Ok(false));
        }
        let adds: Vec<Vec<String>> = self
            .planned
            .iter()
            .filter(|p| p.class.adds() && p.kind != PKind::Dir)
            .map(|p| p.dest.clone())
            .collect();
        // A line names a path of its own directory or below: only checksum files beside or
        // above an add can name it.
        let mut dirs: BTreeSet<Vec<String>> = BTreeSet::new();
        for p in self.planned.iter().filter(|p| p.class.adds()) {
            for k in 0..p.dest.len() {
                dirs.insert(p.dest[..k].to_vec());
            }
        }
        let mut files: BTreeSet<Vec<String>> = BTreeSet::new();
        for d in &dirs {
            for e in view.list(d)? {
                if matches!(e.kind, super::Kind::File(_)) && is_sums_name(&e.name) {
                    files.insert(d.iter().cloned().chain([e.name]).collect());
                }
            }
        }
        for p in self.planned.iter().filter(|p| p.class.adds()) {
            if p.kind == PKind::File
                && p.dest.last().is_some_and(|n| is_sums_name(n))
                && dirs.contains(&p.dest[..p.dest.len() - 1])
            {
                files.insert(p.dest.clone());
            }
        }
        let mut bytes = 0u64;
        for f in &files {
            let size = self.size_at(view, f)?;
            if size <= MAX_SUMS {
                bytes = bytes.saturating_add(size);
            }
        }
        if files.len() > MAX_SUMS_FILES || bytes > MAX_SUMS_BYTES {
            return Ok(Err(format!(
                "{} checksum files of {bytes} bytes beside or above what the run adds, past \
                 the {MAX_SUMS_FILES} files and {MAX_SUMS_BYTES} bytes a run checks: import a \
                 directory at a time, or check none (--no-verify)",
                files.len()
            )));
        }
        if self.req.plan {
            return Ok(Ok(false));
        }
        let mut checked: BTreeMap<Vec<String>, Checked> = BTreeMap::new();
        for file in files {
            let Some(sums) = self.sums_at(view, &file)? else {
                continue;
            };
            let dir = file[..file.len() - 1].to_vec();
            let mut c = Checked::default();
            let file_added = self.is_add(&file);
            let mut touched_add = file_added;
            for (want, name) in &sums.lines {
                let named: Vec<String> = dir.iter().cloned().chain(name.iter().cloned()).collect();
                let mut touched = Vec::new();
                // A line names a path, not a link: no hop yet.
                let walked = self.walk(view, &dir, &name.join("/"), 0, &mut touched)?;
                let touches = file_added || touched.iter().any(|t| self.is_add(t));
                touched_add |= touches;
                for t in &touched {
                    if !matches!(self.candidate(view, t)?, Some(PKind::Dir) | None) {
                        c.members.insert(t.clone());
                    }
                }
                // What it names is a member even when the run does not bring it.
                if self.candidate(view, &named)? != Some(PKind::Dir) {
                    c.members.insert(named.clone());
                }
                let accepted = self.req.accept_mismatch.iter().any(|g| g.matches(&named));
                if !touches || accepted || sums.unrecognized.is_some() {
                    continue;
                }
                let got = match walked {
                    Walked::Found(at, PKind::File) => match self.sha256_at(view, &at)? {
                        Some(got) => Some(got),
                        // An addition has no digest until ingestion.
                        None => continue,
                    },
                    Walked::Found(..) => Some("a directory".into()),
                    Walked::Missing(_) | Walked::Escapes => {
                        if !self.by_dest.contains_key(&named) {
                            self.orphans.push(Line {
                                path: named.join("/"),
                                action: "sums-orphan".into(),
                                file: Some(file.join("/")),
                                want: Some(want.clone()),
                                ..Line::default()
                            });
                            continue;
                        }
                        None
                    }
                };
                if got.as_deref() != Some(want.as_str()) && c.failing.is_none() {
                    c.failing = Some(Failing::Line(named, want.clone(), got));
                }
            }
            if let Some(covers) = &sums.unrecognized {
                // A `<name>.sha256sum` names `<name>`, whatever else it says.
                let stem: Option<Vec<String>> = file
                    .last()
                    .and_then(|n| stem(n))
                    .map(|s| dir.iter().cloned().chain([s.to_string()]).collect());
                let mut covered: Vec<Vec<String>> = stem.iter().cloned().collect();
                for cover in covers {
                    match cover {
                        Cover::Path(n) => {
                            covered.push(dir.iter().cloned().chain(n.iter().cloned()).collect());
                        }
                        Cover::Prefix(p) if p.is_empty() && stem.is_some() => {}
                        Cover::Prefix(p) => covered.extend(
                            adds.iter()
                                .filter(|a| {
                                    a.len() > dir.len()
                                        && a.starts_with(&dir)
                                        && a[dir.len()..].join("/").starts_with(p.as_str())
                                })
                                .cloned(),
                        ),
                    }
                }
                // Each with what its resolution passes through and ends on, as a line's.
                for path in covered {
                    let mut touched = vec![path.clone()];
                    let rel = path[dir.len()..].join("/");
                    self.walk(view, &dir, &rel, 0, &mut touched)?;
                    for t in touched {
                        if self.candidate(view, &t)? != Some(PKind::Dir) {
                            touched_add |= self.is_add(&t);
                            c.members.insert(t);
                        }
                    }
                }
                let accepted = self
                    .req
                    .accept_mismatch
                    .iter()
                    .any(|g| g.matches(&file) || stem.as_ref().is_some_and(|s| g.matches(s)));
                if touched_add && !accepted {
                    c.failing = Some(Failing::Unrecognized);
                }
            }
            c.members.insert(file.clone());
            let sigs: Vec<Vec<String>> = c.members.iter().map(|m| signature(m)).collect();
            c.members.extend(sigs);
            checked.insert(file, c);
        }
        // Bundles sharing a member are one: a failing line holds back all of it.
        let files: Vec<&Vec<String>> = checked.keys().collect();
        let mut group: Vec<usize> = (0..files.len()).collect();
        fn find(g: &mut [usize], i: usize) -> usize {
            let mut r = i;
            while g[r] != r {
                r = g[r];
            }
            g[i] = r;
            r
        }
        let mut owner: BTreeMap<&Vec<String>, usize> = BTreeMap::new();
        for (i, f) in files.iter().enumerate() {
            for m in &checked[*f].members {
                match owner.get(m) {
                    Some(&j) => {
                        let (a, b) = (find(&mut group, i), find(&mut group, j));
                        group[a] = b;
                    }
                    None => {
                        owner.insert(m, i);
                    }
                }
            }
        }
        let mut changed = false;
        for (i, f) in files.iter().enumerate() {
            let Some(failing) = &checked[*f].failing else {
                continue;
            };
            let root = find(&mut group, i);
            let mut bundle: BTreeSet<Vec<String>> = BTreeSet::new();
            for (j, g) in files.iter().enumerate() {
                if find(&mut group, j) == root {
                    bundle.extend(checked[*g].members.iter().cloned());
                }
            }
            for m in bundle {
                let Some(&k) = self.by_dest.get(&m) else {
                    continue;
                };
                if !self.planned[k].class.adds() {
                    continue;
                }
                self.planned[k].class = match failing {
                    Failing::Line(named, want, got) => {
                        let this = m == *named;
                        Class::Withheld {
                            file: f.join("/"),
                            want: this.then(|| want.clone()),
                            got: if this { got.clone() } else { None },
                            unrecognized: false,
                        }
                    }
                    Failing::Unrecognized => Class::Withheld {
                        file: f.join("/"),
                        want: None,
                        got: None,
                        unrecognized: true,
                    },
                };
                changed = true;
            }
        }
        Ok(Ok(changed))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fx, go, mode, put, req};
    use super::super::{Request, Status};
    use super::*;
    use crate::artifacts::batch::tests::{listing, top};
    use crate::artifacts::policy::PathGlob;

    fn sum(bytes: &[u8]) -> String {
        crate::sha256_hex_raw(bytes)
    }

    #[test]
    fn checksum_lines_are_sha256sum_s() {
        let h = "a".repeat(64);
        let names = |p: &str| p.split('/').map(str::to_string).collect::<Vec<_>>();
        let ok = format!("{h}  x.iso\n{h} *./sub/y\n\n");
        assert_eq!(
            parse(ok.as_bytes()),
            Sums {
                lines: vec![(h.clone(), names("x.iso")), (h.clone(), names("sub/y"))],
                unrecognized: None,
            }
        );
        let covers = |s: &str| parse(s.as_bytes()).unrecognized;
        let prefix = |p: &str| Cover::Prefix(p.to_string());
        for (bad, cover) in [
            // Naming nothing it can be read for: anything.
            (format!("{h}  ../x\n"), vec![prefix("")]),
            (format!("{h}  a//b\n"), vec![prefix("")]),
            (format!("{}  x\n", "g".repeat(64)), vec![prefix("")]),
            ("short  x\n".to_string(), vec![prefix("")]),
            ("# a comment\n".to_string(), vec![prefix("")]),
            (format!("{h}\n"), vec![prefix("")]),
            // A line ending in `\r`, one space, BSD's form: what they name.
            (format!("{h} x\n"), vec![Cover::Path(names("x"))]),
            (format!("{h}  x\r\n"), vec![Cover::Path(names("x"))]),
            (
                format!("SHA256 (sub/y) = {h}\n"),
                vec![Cover::Path(names("sub/y"))],
            ),
            (
                format!("SHA256 (y) = {h}\r\n"),
                vec![Cover::Path(names("y"))],
            ),
            // A comment beside a line names what the line names.
            (format!("# sums\n{h}  x\n"), vec![Cover::Path(names("x"))]),
            // A last line with no newline: the start of its path, all of it unknown when cut
            // before.
            (
                format!("{h}  x\n{h}  y.i"),
                vec![Cover::Path(names("x")), prefix("y.i")],
            ),
            (format!("{h}  x"), vec![prefix("x")]),
            (format!("{h}  x\r"), vec![prefix("x")]),
            (h[..10].to_string(), vec![prefix("")]),
            (String::new(), vec![prefix("")]),
            ("\n\n".to_string(), vec![prefix("")]),
        ] {
            assert_eq!(covers(&bad), Some(cover), "{bad:?}");
        }
        assert_eq!(parse(&[0xff, b'\n']).unrecognized, Some(vec![prefix("")]));
        assert_eq!(
            parse(&vec![b'\n'; MAX_SUMS as usize + 1]).unrecognized,
            Some(vec![prefix("")])
        );
        assert!(is_sums_name("SHA256SUMS") && is_sums_name("a.iso.sha256sum"));
        assert!(!is_sums_name("a.iso.md5"));
        assert_eq!(stem("a.iso.sha256sum"), Some("a.iso"));
        assert_eq!(stem("a.iso.sha256"), Some("a.iso"));
        assert_eq!(stem(".sha256"), None);
    }

    /// Empty, truncated, CRLF and BSD checksum files withhold themselves and possible
    /// targets unless accepted or unrelated to the additions.
    #[test]
    fn unrecognized_sums_hold_back_what_they_may_name() {
        let fx = fx("sums-unrecognized", |_| {});
        let s = &fx.src;
        let h = sum(b"b");
        // Caught between creating the checksum file and writing it.
        put(s, "empty/x.iso", b"x", 1);
        put(s, "empty/x.iso.sha256sum", b"", 1);
        put(s, "empty/other", b"o", 1);
        // Cut in its hash, or in the name of its last line.
        put(s, "hash/y.iso", b"y", 1);
        put(s, "hash/y.iso.sha256sum", &h.as_bytes()[..20], 1);
        put(s, "name/a", b"a", 1);
        put(s, "name/b.iso", b"b", 1);
        put(s, "name/b.iso.sig", b"sig", 1);
        put(s, "name/c", b"c", 1);
        put(
            s,
            "name/SHA256SUMS",
            format!("{}  a\n{h}  b.i", sum(b"a")).as_bytes(),
            1,
        );
        // Cut before any name: all of its directory.
        put(s, "all/p", b"p", 1);
        put(s, "all/sub/q", b"q", 1);
        put(s, "all/SHA256SUMS", &h.as_bytes()[..64], 1);
        // Right sums in another form.
        put(s, "crlf/z.iso", b"z", 1);
        put(
            s,
            "crlf/z.iso.sha256",
            format!("{}  z.iso\r\n", sum(b"z")).as_bytes(),
            1,
        );
        put(s, "bsd/w.iso", b"w", 1);
        put(
            s,
            "bsd/SHA256SUMS",
            format!("SHA256 (w.iso) = {}\n", sum(b"w")).as_bytes(),
            1,
        );
        let ran = go(&fx, &req(&fx, "", "release:iso/"));
        assert_eq!(ran.status, Status::Incomplete);
        for (path, file) in [
            ("empty/x.iso", "empty/x.iso.sha256sum"),
            ("empty/x.iso.sha256sum", "empty/x.iso.sha256sum"),
            ("hash/y.iso", "hash/y.iso.sha256sum"),
            ("name/a", "name/SHA256SUMS"),
            ("name/b.iso", "name/SHA256SUMS"),
            ("name/b.iso.sig", "name/SHA256SUMS"),
            ("name/SHA256SUMS", "name/SHA256SUMS"),
            ("all/p", "all/SHA256SUMS"),
            ("all/sub/q", "all/SHA256SUMS"),
            ("crlf/z.iso", "crlf/z.iso.sha256"),
            ("bsd/w.iso", "bsd/SHA256SUMS"),
        ] {
            let l = ran.line(path);
            assert_eq!(l.action, "withheld", "{path}");
            assert_eq!(l.reason.as_deref(), Some("sums-unrecognized"), "{path}");
            assert_eq!(l.file.as_deref(), Some(file), "{path}");
        }
        for path in ["empty/other", "name/c", "all/sub"] {
            assert_eq!(ran.action(path), Some("added"), "{path}");
        }
        // Accepted by the checksum file's path or the file it is named after.
        let ran = go(
            &fx,
            &Request {
                accept_mismatch: vec![
                    PathGlob::parse("empty/x.iso.sha256sum").unwrap(),
                    PathGlob::parse("hash/y.iso").unwrap(),
                ],
                ..req(&fx, "", "release:iso/")
            },
        );
        for path in ["empty/x.iso", "empty/x.iso.sha256sum", "hash/y.iso"] {
            assert_eq!(ran.action(path), Some("added"), "{path}");
        }
        // There now, it checks nothing new beside it that it does not name.
        put(s, "empty/later", b"l", 1);
        let ran = go(&fx, &req(&fx, "empty", "release:iso/empty/"));
        assert_eq!(ran.status, Status::Complete, "{:?}", ran.lines);
        assert_eq!(ran.action("empty/later"), Some("added"));
        let ran = go(
            &fx,
            &Request {
                no_verify: true,
                ..req(&fx, "", "release:iso/")
            },
        );
        assert_eq!(ran.action("name/b.iso"), Some("added"));
        assert_eq!(ran.status, Status::Complete, "{:?}", ran.lines);
    }

    /// A new or existing checksum file with no recoverable name withholds all files
    /// and links below it. A named link also withholds its target.
    #[test]
    fn unrecognized_sums_hold_back_what_they_may_reach() {
        let fx = fx("sums-reach", |_| {});
        let s = &fx.src;
        put(s, "c/SHA256SUMS", b"# generated\n", 1);
        put(s, "c/a.iso", b"a", 1);
        put(s, "l/build.iso", b"b", 1);
        std::os::unix::fs::symlink("build.iso", s.join("l/latest.iso")).unwrap();
        put(
            s,
            "l/latest.iso.sha256sum",
            format!("{}  latest.iso\r\n", sum(b"b")).as_bytes(),
            1,
        );
        let ran = go(&fx, &req(&fx, "", "release:iso/"));
        for path in ["c/SHA256SUMS", "c/a.iso", "l/latest.iso", "l/build.iso"] {
            assert_eq!(
                ran.action(path),
                Some("withheld"),
                "{path}: {:?}",
                ran.lines
            );
        }
        // There now, it holds back what is added beside it.
        let ran = go(
            &fx,
            &Request {
                accept_mismatch: vec![PathGlob::parse("c/SHA256SUMS").unwrap()],
                exclude: vec![PathGlob::parse("c/a.iso").unwrap()],
                ..req(&fx, "", "release:iso/")
            },
        );
        assert_eq!(ran.action("c/SHA256SUMS"), Some("added"));
        let ran = go(&fx, &req(&fx, "", "release:iso/"));
        assert_eq!(ran.action("c/a.iso"), Some("withheld"), "{:?}", ran.lines);
    }

    /// A checksum file of the tree whose blob is gone fails the run: what it checks is not
    /// added unchecked.
    #[test]
    fn a_lost_checksum_file_fails_the_run() {
        let fx = fx("sums-lost", |_| {});
        let sums = format!("{}  v.iso\n", sum(b"v1"));
        put(&fx.src, "first/v.iso.sha256sum", sums.as_bytes(), 1);
        go(&fx, &req(&fx, "first", "release:iso/"));
        let (path, _) = fx.a.store.find_blob(&sum(sums.as_bytes())).unwrap();
        path.unlink().unwrap();
        put(&fx.src, "second/v.iso", b"v2", 1);
        let emit = |_: super::super::Event<'_>| {};
        let caller = super::super::Caller {
            anchors: &fx.anchors,
            protected: &fx.protected,
            control: &super::super::tests::IDLE,
            emit: &emit,
        };
        let err = super::super::run(&fx.a, &req(&fx, "second", "release:iso/"), &caller)
            .expect_err("failed");
        assert!(format!("{err:#}").contains("v.iso.sha256sum"), "{err:#}");
        assert_eq!(listing(&fx.a, &top("iso"), ""), ["v.iso.sha256sum"]);
    }

    /// The commit reuses the plan's checksum data without rereading it under the lock.
    #[test]
    fn a_checksum_file_is_read_once_a_run() {
        let fx = fx("sums-once", |_| {});
        let s = &fx.src;
        let sums = format!("{}  v.iso\n", sum(b"v1"));
        put(s, "first/v.iso.sha256sum", sums.as_bytes(), 1);
        go(&fx, &req(&fx, "first", "release:iso/"));
        put(s, "second/v.iso", b"v2", 1);
        // Gone from the store after the plan read it: a commit reading it again would find
        // nothing to check v.iso against.
        let hook = || {
            let hex = sum(sums.as_bytes());
            let (path, _) = fx.a.store.find_blob(&hex).unwrap();
            path.unlink().unwrap();
            assert!(fx.a.store.find_blob(&hex).is_none());
        };
        let ctl = super::super::ingest::Control {
            before_commit: &hook,
            ..super::super::tests::IDLE
        };
        let ran = super::super::tests::go_with(&fx, &req(&fx, "second", "release:iso/"), &ctl);
        assert_eq!(ran.action("v.iso"), Some("withheld"), "{:?}", ran.lines);
    }

    /// File and byte limits apply before storage, even to a plan. `--no-verify`
    /// bypasses both.
    #[test]
    fn too_many_checksum_files_refuse_the_run() {
        let refused = |ran: &super::super::tests::Ran| {
            assert!(
                matches!(&ran.status, Status::Refused(why) if why.contains("--no-verify")),
                "{:?}",
                ran.status
            );
            assert_eq!(ran.progress, (0, 0), "nothing stored");
        };
        let fx = fx("sums-bytes", |_| {});
        let line = format!("{}  f\n", sum(b"f"));
        let big = line.repeat(MAX_SUMS as usize / line.len());
        for i in 0..=MAX_SUMS_BYTES / big.len() as u64 {
            put(&fx.src, &format!("d{i}/SHA256SUMS"), big.as_bytes(), 1);
            put(&fx.src, &format!("d{i}/f"), b"f", 1);
        }
        let r = req(&fx, "", "release:iso/");
        refused(&go(&fx, &r));
        assert!(fx.a.current(&top("iso")).unwrap().is_none());
        let ran = go(
            &fx,
            &Request {
                no_verify: true,
                ..r
            },
        );
        assert_eq!(ran.status, Status::Complete);
        let fx = super::super::tests::fx("sums-count", |_| {});
        for i in 0..=MAX_SUMS_FILES {
            put(&fx.src, &format!("f{i}.sha256"), b"", 1);
        }
        let plan = Request {
            plan: true,
            ..req(&fx, "", "release:iso/")
        };
        refused(&go(&fx, &plan));
        let ran = go(
            &fx,
            &Request {
                no_verify: true,
                ..plan
            },
        );
        assert_eq!(ran.status, Status::Complete);
    }

    /// A good sum adds its bundle; a failing one holds it back, a link to it and the
    /// signatures included; an orphan line is noted; `accept_mismatch` and a sums file
    /// already there apply.
    #[test]
    fn failing_sums_hold_their_bundle_back() {
        let fx = fx("sums", |_| {});
        let s = &fx.src;
        put(s, "good.iso", b"good", 1);
        put(
            s,
            "good.iso.sha256sum",
            format!("{}  good.iso\n", sum(b"good")).as_bytes(),
            1,
        );
        put(s, "bad.iso", b"bad", 1);
        put(s, "bad.iso.sig", b"sig", 1);
        std::os::unix::fs::symlink("bad.iso", s.join("latest.iso")).unwrap();
        put(
            s,
            "latest.iso.sha256sum",
            format!("{}  latest.iso\n", sum(b"other")).as_bytes(),
            1,
        );
        put(
            s,
            "orphan.sha256sum",
            format!("{}  never-there.iso\n", sum(b"x")).as_bytes(),
            1,
        );
        // A payload the run skips holds back the signature beside it.
        put(s, "priv.iso", b"priv", 1);
        mode(&s.join("priv.iso"), 0o600);
        put(s, "priv.iso.sig", b"sig", 1);
        put(
            s,
            "priv.iso.sha256sum",
            format!("{}  priv.iso\n", sum(b"priv")).as_bytes(),
            1,
        );
        let ran = go(&fx, &req(&fx, "", "release:iso/"));
        assert_eq!(ran.status, Status::Incomplete);
        for (path, action) in [
            ("priv.iso", "skipped"),
            ("priv.iso.sig", "withheld"),
            ("priv.iso.sha256sum", "withheld"),
            ("good.iso", "added"),
            ("good.iso.sha256sum", "added"),
            ("bad.iso", "withheld"),
            ("bad.iso.sig", "withheld"),
            ("latest.iso", "withheld"),
            ("latest.iso.sha256sum", "withheld"),
            ("never-there.iso", "sums-orphan"),
        ] {
            assert_eq!(ran.action(path), Some(action), "{path}");
        }
        let l = ran.line("latest.iso");
        assert_eq!(l.want.as_deref(), Some(sum(b"other").as_str()));
        assert_eq!(l.got.as_deref(), Some(sum(b"bad").as_str()));
        let accepted = go(
            &fx,
            &Request {
                accept_mismatch: vec![PathGlob::parse("latest.iso").unwrap()],
                ..req(&fx, "", "release:iso/")
            },
        );
        assert_eq!(accepted.action("latest.iso"), Some("added"));
        assert_eq!(accepted.action("latest.iso.sha256sum"), Some("added"));
        // A sums file the registry holds checks a file added next to it.
        put(
            s,
            "later/v.iso.sha256sum",
            format!("{}  v.iso\n", sum(b"v1")).as_bytes(),
            1,
        );
        assert_eq!(
            go(&fx, &req(&fx, "later", "release:iso/later/")).status,
            Status::Complete
        );
        std::fs::remove_file(s.join("later/v.iso.sha256sum")).unwrap();
        put(s, "later/v.iso", b"v2", 1);
        let ran = go(&fx, &req(&fx, "later", "release:iso/later/"));
        assert_eq!(ran.action("later/v.iso"), Some("withheld"));
        put(s, "later/v.iso", b"v1", 1);
        let ran = go(&fx, &req(&fx, "later", "release:iso/later/"));
        assert_eq!(ran.action("later/v.iso"), Some("added"));
        assert_eq!(
            listing(&fx.a, &top("iso"), "later"),
            ["v.iso", "v.iso.sha256sum"]
        );
    }

    /// Two checksum files naming one file are one bundle; a skipped checksum file holds
    /// nothing back; with `no_verify` nothing is checked.
    #[test]
    fn shared_and_skipped_sums() {
        let fx = fx("sums-shared", |_| {});
        let s = &fx.src;
        put(s, "a", b"a", 1);
        put(s, "b", b"b", 1);
        put(s, "one.sha256", format!("{}  a\n", sum(b"a")).as_bytes(), 1);
        put(
            s,
            "SHA256SUMS",
            format!("{}  a\n{}  b\n", sum(b"a"), sum(b"not b")).as_bytes(),
            1,
        );
        put(s, "c", b"c", 1);
        put(
            s,
            "c.sha256sum",
            format!("{}  c\n", sum(b"wrong")).as_bytes(),
            1,
        );
        mode(&s.join("c.sha256sum"), 0o600);
        let ran = go(&fx, &req(&fx, "", "release:iso/"));
        for path in ["a", "b", "one.sha256", "SHA256SUMS"] {
            assert_eq!(ran.action(path), Some("withheld"), "{path}");
        }
        assert_eq!(ran.action("c"), Some("added"));
        assert_eq!(ran.line("c.sha256sum").reason.as_deref(), Some("private"));
        let ran = go(
            &fx,
            &Request {
                no_verify: true,
                ..req(&fx, "", "release:iso/")
            },
        );
        assert_eq!(ran.action("b"), Some("added"));
    }
}
