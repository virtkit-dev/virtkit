//! Folding or unfolding many files: the work that `vk-registry fold` and `unfold` ask for, whether
//! the running registry or the command itself does it.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::super::dirs::{CURRENT, Directory, Resolved, child_dirs, subdirs};
use super::super::folds::{fold_named, tag_at};
use super::super::objects::{Kind, MANIFEST, ObjectRef, fold};
use super::super::rebuild::worker::Until;
use super::super::{Artifacts, import};
use super::{Gain, Left};
use crate::human_bytes;
use crate::local::end;

/// The most time that one file may take, including the waits for a turn and for a gc.
pub(super) const PER_FILE: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    Fold,
    /// Compute what a fold would gain, and store nothing.
    Plan,
    Unfold,
}

/// What a run is asked to do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Params {
    pub op: Op,
    /// `<root>:<top>/[<path>]`, each a file, or a directory that stands for all the files below it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Used instead of `targets`: every published file or, for an unfold, every fold.
    #[serde(default)]
    pub all: bool,
}

impl Params {
    /// Refuse parameters that no run can use, and say why.
    pub(crate) fn check(&self) -> Result<()> {
        if self.all != self.targets.is_empty() {
            bail!("give at least one target, or --all, but not both");
        }
        for t in &self.targets {
            import::parse_to(t)?;
        }
        Ok(())
    }
}

/// Refuse to unfold files while the registry folds files by itself: it would fold them again.
pub(crate) fn allowed(a: &Artifacts, params: &Params) -> Result<()> {
    if params.op == Op::Unfold && a.fold_after.is_some() {
        bail!(
            "unfold is refused while the configuration has an [artifacts.fold] section, because \
             the registry would fold the files again: remove the [artifacts.fold] section, \
             restart the registry if it is running, then run unfold again"
        );
    }
    Ok(())
}

/// What became of one file.
#[derive(Debug, Serialize)]
struct Line<'a> {
    /// The first path at which the file was found. For a fold that `unfold --all` found, the digest
    /// of the file object.
    path: &'a str,
    /// The digest of the file object.
    file: &'a str,
    /// `folded`, `plan`, `unfolded`, `left` or `failed`.
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    /// Bytes added to the store or, for a file that is not folded, that folding would add.
    #[serde(skip_serializing_if = "Option::is_none")]
    added: Option<u64>,
    /// The most bytes that a gc may free.
    #[serde(skip_serializing_if = "Option::is_none")]
    frees: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    /// For a file left as it is: whether another run may succeed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    retry: bool,
}

#[derive(Debug, Default, Serialize)]
struct Totals {
    files: u64,
    /// Files folded, files unfolded, or files that a dry run would fold.
    done: u64,
    /// Files left as they are, for which another run would do no better.
    left: u64,
    /// Files left as they are, for which another run may succeed.
    retry: u64,
    failed: u64,
    /// Files that the run did not get to, because it ended early.
    not_reached: u64,
    added: u64,
    frees: u64,
}

/// The files of a run. Each file object is there once, even if the file has several names.
#[derive(Default)]
struct Files {
    seen: HashSet<String>,
    list: Vec<File>,
}

struct File {
    path: String,
    digest: String,
}

impl Files {
    fn add(&mut self, path: String, digest: &str) {
        if self.seen.insert(digest.to_string()) {
            let digest = digest.to_string();
            self.list.push(File { path, digest });
        }
    }
}

impl Artifacts {
    /// Every file that `targets` name in the current trees or, with `all`, every file of every
    /// publication directory. A link in the path of a target is followed. A link below a target is
    /// not: if it leads to a file of the directory, that file is found under its own name.
    fn files_of(&self, targets: &[String], all: bool) -> Result<Files> {
        let mut files = Files::default();
        if all {
            for dir in self.publication_dirs()? {
                // A directory removed since the listing has no file.
                let Some((_, record)) = self.current(&dir)? else {
                    continue;
                };
                let Directory::Publish { root, top } = &dir else {
                    continue;
                };
                let at = format!("{root}:{top}");
                self.files_below(&at, &record.current, &mut files)?;
            }
        }
        for target in targets {
            let (root, top, names) = import::parse_to(target)?;
            let at = format!("{root}:{top}");
            let dir = Directory::Publish { root, top };
            let found = match self.current(&dir)? {
                Some((_, record)) => self.resolve(&record.current, &names.join("/"))?,
                None => None,
            };
            let Some((found, names)) = found else {
                bail!("{target}: not found");
            };
            let at = [&[at], &names[..]].concat().join("/");
            match found {
                Resolved::Dir(tree) => self.files_below(&at, &tree, &mut files)?,
                Resolved::File(e) => files.add(at, &e.object.digest),
            }
        }
        Ok(files)
    }

    fn files_below(&self, at: &str, tree: &ObjectRef, files: &mut Files) -> Result<()> {
        let entries = self.entries(tree);
        for e in entries.with_context(|| format!("reading {at}"))? {
            let path = format!("{at}/{}", e.name);
            match &e.kind {
                Kind::File(_) => files.add(path, &e.object.digest),
                Kind::Dir(_) => self.files_below(&path, &e.object, files)?,
                Kind::Link { .. } => {}
            }
        }
        Ok(())
    }

    /// When each file object that has a fold was folded, by the hex digest of the file object. This
    /// is the time of the fold's tag, and the tag is not read. If the tag cannot be looked at, the
    /// file object counts as folded long ago.
    pub(super) fn folded_at(&self) -> Result<HashMap<String, SystemTime>> {
        let mut folds = HashMap::new();
        let at = self.store.root.at("repos").join(fold::REPOSITORIES);
        for hex in subdirs(&at)? {
            match at.clone().join(&hex).join("tags").join(CURRENT).stat() {
                Ok(tag) => folds.insert(hex, tag.modified()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => folds.insert(hex, SystemTime::UNIX_EPOCH),
            };
        }
        Ok(folds)
    }

    /// Returns two lists. The first has the file objects that have a fold, even if the fold is
    /// damaged or nothing names the file any more. The second has the tags that are among the folds
    /// but are not folds. An entry that cannot be read is an error, and is never skipped.
    pub(crate) fn folds(&self) -> Result<(Vec<String>, Vec<String>)> {
        let (mut folds, mut others) = (Vec::new(), Vec::new());
        let at = self.store.root.join("repos").join(fold::REPOSITORIES);
        let opened = |at: &vk_fs::At<'_>| match at.base().dir(at.rel()) {
            Ok(dir) => Ok(Some(dir)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("opening {at}")),
        };
        let Some(dir) = opened(&at)? else {
            return Ok((folds, others));
        };
        for name in child_dirs(&dir)? {
            let tags = at.clone().join(&name).join("tags");
            let Some(dir) = opened(&tags)? else {
                continue;
            };
            let name = name.to_string_lossy();
            let repository = format!("{}/{name}", fold::REPOSITORIES);
            let listing = || format!("listing {tags}");
            for e in dir.entries().with_context(listing)? {
                let tag = e.with_context(listing)?.into_name();
                let Some(names) = tag_at(&tags.clone().join(&tag))? else {
                    continue;
                };
                // A tag that names nothing sound may be a fold: a gc also keeps it as one.
                let is_fold = match fold_named(&names) {
                    Some(hex) => self.store.is_fold(hex)?,
                    None => true,
                };
                match fold::file_of(&repository) {
                    Some(hex) if is_fold && tag == CURRENT => folds.push(format!("sha256:{hex}")),
                    _ => others.push(format!("{repository}:{}", tag.to_string_lossy())),
                }
            }
        }
        folds.sort();
        others.sort();
        Ok((folds, others))
    }
}

/// Do what `params` ask on the files of `a`, and call `emit` with one event per file. The run ends
/// early once `stopped` returns a reason. Returns the `end` event. An error means that the run
/// could not start, or that `unfold --all` could not list the folds that are left at its end.
pub(crate) fn run(
    a: &Artifacts,
    params: &Params,
    stopped: &dyn Fn() -> Option<&'static str>,
    emit: &dyn Fn(&Value),
) -> Result<Value> {
    params.check()?;
    allowed(a, params)?;
    let every_fold = params.op == Op::Unfold && params.all;
    let files = if every_fold {
        let (folds, others) = a.folds()?;
        for tag in others {
            emit(&json!({"event": "other", "tag": tag}));
        }
        let mut files = Files::default();
        for digest in folds {
            files.add(digest.clone(), &digest);
        }
        files
    } else {
        a.files_of(&params.targets, params.all)?
    };
    let mut totals = Totals::default();
    let mut planned = HashSet::new();
    let (mut ends, mut full, mut no_disk) = (None, false, false);
    for file in &files.list {
        // Check for a hand-over before each file. The work on a file may leave the file at once,
        // before it makes this check itself.
        ends = stopped().or_else(|| a.handing_over().then_some("handing-over"));
        if ends.is_some() {
            break;
        }
        let until = Until {
            deadline: Instant::now() + PER_FILE,
            stop: &|| stopped().is_some(),
        };
        let mut line = Line {
            path: &file.path,
            file: &file.digest,
            result: "left",
            size: a.size_of(&file.digest),
            added: None,
            frees: None,
            reason: None,
            retry: false,
        };
        let gains = |line: &mut Line<'_>, g: Gain| {
            (line.added, line.frees) = (Some(g.added), Some(g.frees));
        };
        let done = match params.op {
            Op::Fold => a.fold_file(&file.digest, &until).map(|r| r.map(Some)),
            Op::Plan => {
                let plan = a.plan_fold(&file.digest, &until, &mut planned);
                plan.map(|r| r.map(Some))
            }
            Op::Unfold => a
                .unfold_file(&file.digest, &until)
                .map(|r| r.map(|done| done.map(|added| Gain { added, frees: 0 }))),
        };
        match done {
            Ok(Ok(Some(gain))) => {
                gains(&mut line, gain);
                totals.done += 1;
                totals.added += gain.added;
                totals.frees += gain.frees;
                line.result = match params.op {
                    Op::Fold => "folded",
                    Op::Plan => "plan",
                    Op::Unfold => {
                        line.frees = None;
                        "unfolded"
                    }
                };
            }
            Ok(Ok(None)) => {
                totals.left += 1;
                line.reason = Some("the file is not folded".into());
            }
            Ok(Err(left)) => {
                match left {
                    Left::NotWorth(gain) => gains(&mut line, gain),
                    Left::Stopped => ends = Some(stopped().unwrap_or("cancelled")),
                    Left::HandingOver => ends = Some("handing-over"),
                    Left::Full => full = true,
                    Left::NoRoom => no_disk = true,
                    _ => {}
                }
                line.retry = left.may_pass();
                match line.retry {
                    true => totals.retry += 1,
                    // The file is still folded, and another run would not change that.
                    false if params.op == Op::Unfold => {
                        totals.failed += 1;
                        line.result = "failed";
                    }
                    false => totals.left += 1,
                }
                line.reason = Some(left.to_string());
            }
            Err(e) => {
                totals.failed += 1;
                line.result = "failed";
                line.reason = Some(format!("{e:#}"));
            }
        }
        totals.files += 1;
        let mut event = serde_json::to_value(&line)?;
        if let Some(o) = event.as_object_mut() {
            o.insert("event".into(), json!("file"));
        }
        emit(&event);
        if ends.is_some() {
            break;
        }
        // An unfold continues, because a smaller file may still fit.
        if (full || no_disk) && params.op != Op::Unfold {
            break;
        }
    }
    totals.not_reached = files.list.len() as u64 - totals.files;
    if let Some(status) = ends {
        return Ok(end(status, json!({ "op": params.op, "summary": totals })));
    }
    let mut reasons = Vec::new();
    if full {
        reasons.push(
            "the store is full: run a gc, or raise the store's `cap` and restart the registry, \
             then run the command again"
                .to_string(),
        );
    }
    if no_disk {
        reasons.push(
            "there is too little free disk space: free some space, then run the command again"
                .to_string(),
        );
    }
    let mut status = match (totals.failed, totals.retry) {
        (0, 0) => "complete",
        (0, _) if !full && !no_disk => "again",
        _ => "incomplete",
    };
    if every_fold {
        let still = a
            .folds()
            .context("listing the files that are still folded")?
            .0;
        if !still.is_empty() {
            reasons.insert(0, format!("files still folded: {}", still.len()));
            // The other statuses already say that the unfold is not complete, and whether to run
            // the command again.
            if status == "complete" {
                status = "failed";
            }
        }
    }
    let mut more = json!({ "op": params.op, "summary": totals });
    if !reasons.is_empty() {
        more["reason"] = json!(reasons.join("; "));
    }
    Ok(end(status, more))
}

impl Artifacts {
    /// The size of the file that the file object `file` describes, if the object can be read.
    fn size_of(&self, file: &str) -> Option<u64> {
        let object = ObjectRef {
            media_type: MANIFEST.into(),
            digest: file.into(),
            size: 0,
        };
        self.file(&object).ok().map(|(info, _)| info.size)
    }
}

/// Describe `event` in words, for a person. Returns `None` if there is nothing to say about it.
pub(crate) fn in_words(event: &Value) -> Option<String> {
    let text = |key: &str| event[key].as_str().unwrap_or_default();
    let bytes = |key: &str| human_bytes(event[key].as_u64().unwrap_or(0));
    match text("event") {
        "file" => {
            let size = match event["size"].as_u64() {
                Some(n) => format!(" ({})", human_bytes(n)),
                None => String::new(),
            };
            let gain = || {
                format!(
                    "{} added to the store, and a gc can free up to {}",
                    bytes("added"),
                    bytes("frees")
                )
            };
            let what = match text("result") {
                "folded" => format!("folded: {}", gain()),
                "plan" => format!("would be folded: {}", gain()),
                "unfolded" => format!("unfolded: {} added to the store", bytes("added")),
                "left" if event["added"].is_u64() => {
                    format!("left as it is: {}; if folded: {}", text("reason"), gain())
                }
                "left" => format!("left as it is: {}", text("reason")),
                _ => format!("failed: {}", text("reason")),
            };
            Some(format!("{}{size}: {what}", text("path")))
        }
        "other" => Some(format!(
            "{}: this tag is not a fold, left as it is",
            text("tag")
        )),
        "end" => {
            let mut said = match text("status") {
                "again" => "the work is not complete: run the command again",
                "busy" => {
                    "another `fold` or `unfold` command is running: run the command again once \
                     that one is done"
                }
                "starting" => "the registry is starting: run the command again",
                "read-only" => {
                    "the registry is read-only: run the command again once the registry accepts \
                     writes"
                }
                "handing-over" => "the registry is restarting: run the command again",
                "cancelled" => "interrupted: run the command again",
                status => status,
            }
            .to_string();
            if let Some(r) = event["reason"].as_str() {
                said.push_str(&format!(": {r}"));
            }
            let s = &event["summary"];
            if let Some(files) = s["files"].as_u64() {
                let n = |key: &str| s[key].as_u64().unwrap_or(0);
                let (done, added) = match event["op"] == json!(Op::Plan) {
                    true => ("would be folded", "would be added"),
                    false => ("done", "added"),
                };
                said.push_str(&format!(
                    "; {files} files: {} {done}, {} left as they are, {} to try again, {} failed; \
                     {} {added} to the store",
                    n("done"),
                    n("left"),
                    n("retry"),
                    n("failed"),
                    human_bytes(n("added"))
                ));
                if n("not_reached") > 0 {
                    said.push_str(&format!(", {} not reached", n("not_reached")));
                }
                if n("frees") > 0 {
                    said.push_str(&format!(
                        ", and a gc can free up to {}",
                        human_bytes(n("frees"))
                    ));
                }
            }
            if let Some(r) = event["running"].as_object() {
                said.push_str(&format!(" (already running: {})", json!(r)));
            }
            Some(said)
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::{Cell, RefCell};

    use super::super::super::dirs::tests::{age, open, released_binary};
    use super::super::super::folds::tests::{
        BEFORE_FOLDS, DAY, chunks_of, gc, has, name, store_cut, tag,
    };
    use super::super::super::objects::Entry;
    use super::super::super::rebuild::tests::{gzip, words, zip};
    use super::super::super::rebuild::worker::tests::program;
    use super::*;
    use crate::digest_hex;
    use crate::local::{exit, exit_of};

    /// A ZIP of four members with the same content, whose fold takes about a third of its size.
    pub(crate) fn a_zip(seed: u64) -> Vec<u8> {
        let content = words(seed, 300_000);
        zip(&["a", "b", "c", "d"].map(|name| (name, &content[..])))
    }

    /// Make the directory `top` name `files`, which are given in the order of their names. A file
    /// of no bytes stands for a link to the first file.
    pub(crate) fn publish(a: &Artifacts, top: &str, files: &[(&str, &[u8])]) -> Vec<String> {
        let mut digests = Vec::new();
        name(a, top, |set| {
            let mut entries = Vec::new();
            for (name, bytes) in files {
                let (info, object) = store_cut(a, bytes, 60_000);
                digests.push(object.digest.clone());
                let link = Kind::Link {
                    target: files[0].0.into(),
                };
                entries.push(Entry {
                    name: name.to_string(),
                    kind: match bytes.is_empty() {
                        true => link,
                        false => Kind::File(info),
                    },
                    object,
                    mode: 0o644,
                    mtime: 0,
                    set: set.clone(),
                    owner: None,
                    order: None,
                    origin: None,
                });
            }
            entries
        });
        digests
    }

    pub(crate) fn params(op: Op, targets: &[&str]) -> Params {
        Params {
            op,
            targets: targets.iter().map(|t| t.to_string()).collect(),
            all: targets.is_empty(),
        }
    }

    /// Run `op` on `targets`. Returns what the run says of each file, then its `end` event.
    fn ran(a: &Artifacts, op: Op, targets: &[&str]) -> (Vec<(String, String)>, Value) {
        let said = RefCell::new(Vec::new());
        let ended = run(a, &params(op, targets), &|| None, &|e| {
            assert!(in_words(e).is_some(), "{e}");
            let text = |key: &str| e[key].as_str().map(str::to_string);
            let of = text("path").or(text("tag")).unwrap();
            let what = text("reason").or(text("result")).or(text("event"));
            said.borrow_mut().push((of, what.unwrap()));
        });
        let ended = ended.unwrap();
        assert!(in_words(&ended).is_some());
        (said.into_inner(), ended)
    }

    fn of(said: &[(&str, &str)]) -> Vec<(String, String)> {
        let owned = |(a, b): &(&str, &str)| (a.to_string(), b.to_string());
        said.iter().map(owned).collect()
    }

    /// A run takes each file once, even if the file has several names, whether the run is given
    /// paths or takes all that is published. An unfold of all takes every fold, even the fold of a
    /// file that is no longer published.
    #[test]
    fn a_run_takes_each_file_once() {
        let a = open("runs");
        let (one, two) = (a_zip(1), gzip(&words(2, 300_000).repeat(4)));
        let files: [(&str, &[u8]); 4] = [("a", &one), ("b", &two), ("c", b""), ("d", &one)];
        publish(&a, "x", &files);
        let kept = publish(&a, "y", &[("e", &two), ("f", b"text")]);
        let plain = "the file does not start like a ZIP or a gzip file";

        let (said, end) = ran(&a, Op::Plan, &[]);
        let plan = of(&[
            ("release:x/a", "plan"),
            ("release:x/b", "plan"),
            ("release:y/f", plain),
        ]);
        assert_eq!((&said, &end["status"]), (&plan, &json!("complete")));
        assert!(a.folds().unwrap().0.is_empty());
        // The targets reach the same file through a link, then through another name.
        let (said, _) = ran(&a, Op::Fold, &["release:x/c", "release:x/d", "release:x/"]);
        assert_eq!(
            said,
            of(&[("release:x/a", "folded"), ("release:x/b", "folded")])
        );
        let (said, end) = ran(&a, Op::Fold, &[]);
        let again = of(&[
            ("release:x/a", "the file is already folded"),
            ("release:x/b", "the file is already folded"),
            ("release:y/f", plain),
        ]);
        assert_eq!((&said, &end["status"]), (&again, &json!("complete")));
        assert_eq!(end["summary"]["left"], 3);
        for absent in ["release:x/none", "release:none/", "other:x/", "release"] {
            let asked = params(Op::Fold, &[absent]);
            assert!(run(&a, &asked, &|| None, &|_| {}).is_err(), "{absent}");
        }

        gc(&a);
        let (said, end) = ran(&a, Op::Unfold, &["release:y/"]);
        let unfolded = of(&[
            ("release:y/e", "unfolded"),
            ("release:y/f", "the file is not folded"),
        ]);
        assert_eq!((said, &end["status"]), (unfolded, &json!("complete")));
        assert!(chunks_of(&a, &kept[0]).iter().all(|c| has(&a, c)));
        // Nothing names the other folded file any more.
        let first = a.folds().unwrap().0;
        publish(&a, "x", &[("f", b"text")]);
        let (said, end) = ran(&a, Op::Unfold, &[]);
        assert_eq!(said, of(&[(&first[0], "unfolded")]));
        assert_eq!(end["status"], "complete");
        assert_eq!(ran(&a, Op::Unfold, &[]).0, []);
    }

    /// An unfold of all reports the tags that are not folds. It fails if it cannot read an entry:
    /// otherwise it would claim that no file is folded any more.
    #[test]
    fn an_unfold_of_all_leaves_none_unseen() {
        let a = open("runs-strict");
        let file = &publish(&a, "x", &[("a", &a_zip(3))])[0];
        ran(&a, Op::Fold, &[]);
        let image = json!({"schemaVersion": 2, "layers": []}).to_string();
        let named = format!("folds/{}", "ab".repeat(32));
        let ctype = crate::DEFAULT_MANIFEST_TYPE;
        (a.store
            .put_manifest(&named, CURRENT, ctype, image.as_bytes()))
        .unwrap();
        let theirs = format!("{named}:{CURRENT}");

        // With a damaged chunk, the unfold fails and loses neither the fold nor the file.
        let chunk = &chunks_of(&a, file)[0];
        let chunk = a.store.find_blob(digest_hex(chunk).unwrap()).unwrap().0;
        let chunk = crate::path_of(chunk);
        let sound = std::fs::read(&chunk).unwrap();
        std::fs::write(&chunk, vec![0; sound.len()]).unwrap();
        let (said, end) = ran(&a, Op::Unfold, &[]);
        assert_eq!(said[0], (theirs.clone(), "other".into()));
        assert!(said[1].1.contains("damaged"), "{said:?}");
        assert_eq!(end["status"], "incomplete");
        assert_eq!(end["reason"], "files still folded: 1");
        std::fs::write(&chunk, sound).unwrap();

        // A tag that names nothing sound still counts as a fold.
        let named = std::fs::read(tag(&a, file)).unwrap();
        std::fs::write(tag(&a, file), "nothing").unwrap();
        assert_eq!(a.folds().unwrap().0, std::slice::from_ref(file));
        std::fs::write(tag(&a, file), named).unwrap();

        let tags = tag(&a, file).parent().unwrap().to_path_buf();
        let aside = tags.with_file_name("aside");
        std::fs::rename(&tags, &aside).unwrap();
        std::os::unix::fs::symlink(&aside, &tags).unwrap();
        let asked = params(Op::Unfold, &[]);
        assert!(run(&a, &asked, &|| None, &|_| {}).is_err());
        std::fs::remove_file(&tags).unwrap();
        std::fs::rename(&aside, &tags).unwrap();
        let (said, end) = ran(&a, Op::Unfold, &[]);
        assert_eq!(
            said,
            [(theirs, "other".into()), (file.clone(), "unfolded".into())]
        );
        assert_eq!(end["status"], "complete");
    }

    /// The last line says what a dry run would do, and when to run the command again.
    #[test]
    fn the_last_line_says_what_to_do() {
        let a = open("runs-last-line");
        publish(&a, "x", &[("a", &a_zip(8))]);
        let said = |op| in_words(&ran(&a, op, &[]).1).unwrap();
        let plan = said(Op::Plan);
        assert!(plan.contains("1 would be folded") && plan.contains("would be added"));
        let fold = said(Op::Fold);
        assert!(fold.contains("1 done") && !fold.contains("would"), "{fold}");
        for status in [
            "again",
            "busy",
            "starting",
            "read-only",
            "handing-over",
            "cancelled",
        ] {
            let said = in_words(&end(status, json!({}))).unwrap();
            assert!(said.contains("run the command again"), "{said}");
        }
    }

    /// A file that an unfold leaves folded is a failure, not a file left as it is.
    #[test]
    fn an_unfold_that_fails_says_so() {
        let mut a = open("runs-damaged");
        publish(&a, "x", &[("a", &a_zip(8)), ("b", b"text")]);
        ran(&a, Op::Fold, &[]);
        gc(&a);
        a.copies.program = program("crash");
        let (said, end) = ran(&a, Op::Unfold, &["release:x/"]);
        assert!(
            said[0]
                .1
                .starts_with("the file cannot be taken apart or rebuilt"),
            "{said:?}"
        );
        assert_eq!(end["status"], "incomplete");
        assert_eq!(
            (&end["summary"]["failed"], &end["summary"]["left"]),
            (&json!(1), &json!(1))
        );
        assert_eq!(ran(&a, Op::Unfold, &[]).1["status"], "incomplete");
    }

    /// A file that exceeds its time limit does not make the run ask to be run again.
    #[test]
    fn a_file_too_slow_is_not_asked_for_again() {
        let mut a = open("runs-slow");
        publish(&a, "x", &[("a", &a_zip(9))]);
        a.copies.taker = program("overtime");
        let (said, end) = ran(&a, Op::Fold, &[]);
        assert!(said[0].1.contains("too long"), "{said:?}");
        assert_eq!(
            (&end["status"], &end["summary"]["left"]),
            (&json!("complete"), &json!(1))
        );
        a.copies.taker = program("decompose");
        ran(&a, Op::Fold, &[]);
        gc(&a);
        a.copies.program = program("overtime");
        let (_, end) = ran(&a, Op::Unfold, &["release:x/"]);
        assert_eq!(
            (&end["status"], &end["summary"]["failed"]),
            (&json!("incomplete"), &json!(1))
        );
    }

    /// While files are folded as they age, every unfold is refused, and a fold still works.
    #[test]
    fn no_file_is_unfolded_while_files_are_folded_as_they_age() {
        let mut a = open("runs-aging");
        publish(&a, "x", &[("a", &a_zip(30))]);
        a.fold_after = Some(Duration::from_secs(1));
        assert_eq!(ran(&a, Op::Fold, &[]).1["summary"]["done"], 1);
        for targets in [&[][..], &["release:x/a"], &["release:x/"]] {
            let e = run(&a, &params(Op::Unfold, targets), &|| None, &|_| {}).unwrap_err();
            assert!(e.to_string().contains("[artifacts.fold]"), "{e:#}");
        }
        assert_eq!(a.folds().unwrap().0.len(), 1);
        a.fold_after = None;
        assert_eq!(ran(&a, Op::Unfold, &[]).1["summary"]["done"], 1);
    }

    /// A run that cannot continue says whether to run the command again, or what to do first.
    #[test]
    fn a_run_cut_short_says_what_is_next() {
        let mut a = open("runs-short");
        let (one, two) = (a_zip(4), a_zip(5));
        publish(&a, "x", &[("a", &one), ("b", &two)]);
        let status = |end: &Value| exit_of(end["status"].as_str().unwrap());
        let folded = Cell::new(0);
        let stopped = || (folded.get() > 0).then_some("read-only");
        let count = |_: &Value| folded.set(folded.get() + 1);
        let end = run(&a, &params(Op::Fold, &[]), &stopped, &count).unwrap();
        assert_eq!((status(&end), folded.get()), (exit::AGAIN, 1));
        assert_eq!(end["summary"]["not_reached"], 1);
        assert!(in_words(&end).unwrap().contains(", 1 not reached"));

        let cap = a.cap;
        a.cap = 1;
        let (said, end) = ran(&a, Op::Fold, &[]);
        assert_eq!(said[1], ("release:x/b".into(), Left::Full.to_string()));
        assert_eq!(status(&end), exit::INCOMPLETE);
        assert!(
            end["reason"]
                .as_str()
                .unwrap()
                .contains("raise the store's `cap`")
        );
        gc(&a);
        assert_eq!(status(&ran(&a, Op::Unfold, &[]).1), exit::INCOMPLETE);
        a.cap = cap;

        // The disk is full. A fold and a dry run stop at the first file that finds no room.
        let free = |bytes| *a.copies.beside.lock().unwrap() = bytes;
        free(Some(0));
        publish(&a, "z", &[("d", &a_zip(10)), ("e", &a_zip(11))]);
        for op in [Op::Fold, Op::Plan, Op::Unfold] {
            let targets: &[&str] = match op {
                Op::Unfold => &[],
                _ => &["release:z/"],
            };
            let (said, end) = ran(&a, op, targets);
            assert_eq!((said.len(), status(&end)), (1, exit::INCOMPLETE), "{end}");
            let reason = end["reason"].as_str().unwrap();
            assert!(reason.contains("free disk space"), "{reason}");
        }
        free(None);

        // Something kills the process that rebuilds the file: the next run may succeed.
        let sound = std::mem::replace(&mut a.copies.program, program("kill"));
        let (said, end) = ran(&a, Op::Unfold, &[]);
        assert!(said[0].1.contains("was killed"), "{said:?}");
        assert_eq!(status(&end), exit::AGAIN);
        assert_eq!(end["reason"], "files still folded: 1");
        a.copies.program = sound;
        assert_eq!(status(&ran(&a, Op::Unfold, &[]).1), exit::COMPLETE);
        publish(&a, "y", &[("c", b"text")]);
        assert!(a.stop_writes(Duration::ZERO));
        for op in [Op::Fold, Op::Unfold] {
            let (said, end) = ran(&a, op, &["release:y/"]);
            assert_eq!((said, status(&end)), (Vec::new(), exit::AGAIN));
        }
    }

    /// The last release before folds serves every file of a store that was unfolded, even a file
    /// whose chunks a gc had freed.
    #[test]
    #[ignore = "needs the published binary of the last release before folds"]
    fn the_release_before_folds_reads_what_was_unfolded() {
        let (release, sha256) = BEFORE_FOLDS;
        let binary = released_binary(release, sha256, "VK_REGISTRY_BEFORE_FOLDS");
        let a = open("runs-downgrade");
        let (one, two) = (a_zip(6), gzip(&words(7, 300_000).repeat(4)));
        let files: [(&str, &[u8]); 3] = [("a", &one), ("b", &two), ("c", b"text")];
        let digests = publish(&a, "x", &files);
        assert_eq!(ran(&a, Op::Fold, &[]).1["summary"]["done"], 2);
        age(a.root(), 60 * DAY);
        gc(&a);
        assert!(!has(&a, &chunks_of(&a, &digests[0])[0]));
        assert_eq!(ran(&a, Op::Unfold, &[]).1["status"], "complete");
        let root = a.root().to_path_buf();
        drop(a);

        let ports = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let [addr, dist] = ports.map(|l| l.local_addr().unwrap());
        let config = root.with_file_name("registry.toml");
        let image = root.with_file_name("image");
        let text = format!(
            "addr = \"{addr}\"\nroot = {image:?}\n[artifacts]\nroot = {root:?}\ncap = \"1T\"\n\
             [[publish.root]]\nname = \"release\"\naccess = \"anonymous\"\nhttp = true\n\
             [dist]\nhttp_addr = \"{dist}\"\n"
        );
        std::fs::write(&config, text).unwrap();
        struct Killed(std::process::Child);
        impl Drop for Killed {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let serve = std::process::Command::new(&binary)
            .args(["serve", "--config"])
            .arg(&config)
            .env_remove("NOTIFY_SOCKET")
            .spawn();
        let _registry = Killed(serve.unwrap());
        let patience = Instant::now() + Duration::from_secs(60);
        while std::net::TcpStream::connect(dist).is_err() {
            assert!(Instant::now() < patience, "it does not serve");
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = vk_tls::install_default();
        let rt = tokio::runtime::Runtime::new().unwrap();
        for (name, bytes) in files {
            let url = format!("http://{dist}/release/x/{name}");
            let got =
                rt.block_on(async { reqwest::get(url).await?.error_for_status()?.bytes().await });
            assert!(got.unwrap() == bytes, "{name}");
        }
    }
}
