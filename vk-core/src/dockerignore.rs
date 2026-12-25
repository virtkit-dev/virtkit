//! `.dockerignore` matching, shared by the host builder (to content-hash the files a
//! `COPY` references for its cache key) and the guest `copy` syscall (to filter what it
//! copies). Uses moby's parent-results model: exclusion is inherited from the parent
//! directory and overridden by each pattern matching the path (last match wins), so a
//! `!pattern` re-includes.

use std::path::Path;

use anyhow::{Context, Result};

/// A loaded `.dockerignore`: the context root (to make paths relative) and its ordered
/// patterns. Exclusion is computed per path as the parent directory's state overridden
/// by the patterns matching that path (last match wins), so a `!pattern` re-includes —
/// the model moby's pattern matcher uses (`MatchesUsingParentResults`).
pub struct Ignore {
    root: std::path::PathBuf,
    /// (negated, pattern) in source order. A `negated` pattern (`!…`) re-includes.
    patterns: Vec<(bool, String)>,
}

impl Ignore {
    /// Load `<root>/.dockerignore` (blank lines and `#` comments skipped; a leading `!`
    /// marks a re-include; leading/trailing `/` trimmed). Absent file → no patterns. One that
    /// cannot be read is an error, so what it excludes is never copied for want of patterns.
    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join(".dockerignore");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let patterns = text
            // Windows editors may write a byte order mark.
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| {
                let (neg, body) = match l.strip_prefix('!') {
                    Some(rest) => (true, rest.trim()),
                    None => (false, l),
                };
                let pat = body.trim_start_matches('/').trim_end_matches('/');
                (!pat.is_empty()).then(|| (neg, pat.to_string()))
            })
            .collect();
        Ok(Ignore {
            root: root.to_path_buf(),
            patterns,
        })
    }

    /// `path`'s context-relative form, or None if it is not under the root.
    fn rel<'a>(&self, path: &'a Path) -> Option<std::borrow::Cow<'a, str>> {
        path.strip_prefix(&self.root)
            .ok()
            .map(|r| r.to_string_lossy())
    }

    /// Whether `path` is excluded, given its parent directory's exclude state: inherit
    /// the parent, then let each pattern matching this path override it (last wins). Patterns
    /// never exclude the context root: its relative path is empty, which `*` and `**` would
    /// match.
    pub fn excluded(&self, path: &Path, parent: bool) -> bool {
        let Some(rel) = self.rel(path).filter(|rel| !rel.is_empty()) else {
            return parent;
        };
        let mut ex = parent;
        for (neg, pat) in &self.patterns {
            if glob_match(pat, &rel) {
                ex = !neg;
            }
        }
        ex
    }

    /// Compute the parent state for [`excluded`](Self::excluded) when a wildcard match
    /// skips the walk through its ancestors. Return false at or outside the root.
    pub fn parent_excluded(&self, path: &Path) -> bool {
        let Some(parent) = path.parent() else {
            return false;
        };
        let Ok(rel) = parent.strip_prefix(&self.root) else {
            return false;
        };
        let mut dir = self.root.clone();
        let mut ex = false;
        for c in rel.components() {
            dir.push(c);
            ex = self.excluded(&dir, ex);
        }
        ex
    }

    /// Keep included matches and excluded directories where a `!` pattern could re-include
    /// a descendant, even if the directory is empty. Symlinks count as links.
    pub fn keeps_match(&self, path: &Path, parent: bool) -> bool {
        !self.excluded(path, parent)
            || (std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
                && self.could_reinclude_under(path))
    }

    /// The non-excluded entries a `COPY` of `start` reproduces (within the context root),
    /// as absolute paths, sorted: regular files, symlinks (listed, never followed) and
    /// directories, so a cache key over them tracks a link or a directory's mode, not just
    /// files' bytes. A `start` directory itself is left out, its contents listed: a COPY
    /// never stamps its own mode or owner on the target. `follow_start` resolves `start`
    /// itself when it is a symlink, as the copy does for a source spelled `link/`. Honors
    /// the parent-results model, so a `!` re-included entry beneath an excluded directory
    /// is still returned.
    pub fn included_entries(&self, start: &Path, follow_start: bool) -> Vec<std::path::PathBuf> {
        self.included_entries_below(start, follow_start, false)
    }

    /// [`included_entries`](Self::included_entries) of a `start` whose parent directory's
    /// exclude state is `parent_excluded`.
    pub fn included_entries_below(
        &self,
        start: &Path,
        follow_start: bool,
        parent_excluded: bool,
    ) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        self.collect(start, parent_excluded, Some(follow_start), &mut out);
        out.sort();
        out
    }

    /// `top` is `Some(follow_start)` for `start`, `None` beneath it.
    fn collect(
        &self,
        path: &Path,
        parent_excluded: bool,
        top: Option<bool>,
        out: &mut Vec<std::path::PathBuf>,
    ) {
        let md = match top {
            Some(true) => std::fs::metadata(path),
            _ => std::fs::symlink_metadata(path),
        };
        let Ok(md) = md else {
            return;
        };
        let excluded = self.excluded(path, parent_excluded);
        if md.is_dir() {
            // a fully-excluded dir can be pruned unless a re-include could match below it
            if excluded && !self.could_reinclude_under(path) {
                return;
            }
            let Ok(rd) = std::fs::read_dir(path) else {
                return;
            };
            // Include traversed directories even when excluded: COPY preserves their metadata.
            if top.is_none() {
                out.push(path.to_path_buf());
            }
            let mut kids: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
            kids.sort();
            for k in kids {
                self.collect(&k, excluded, None, out);
            }
        } else if !excluded {
            out.push(path.to_path_buf());
        }
    }

    /// Could a re-include (`!`) pattern match something strictly under directory `path`?
    /// If so an excluded dir must still be descended into; otherwise it can be pruned.
    pub fn could_reinclude_under(&self, path: &Path) -> bool {
        let Some(rel) = self.rel(path) else {
            return false;
        };
        // The context root's relative path is empty and has no components.
        let d: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
        self.patterns
            .iter()
            .filter(|(neg, _)| *neg)
            .any(|(_, pat)| can_match_under(&pat.split('/').collect::<Vec<_>>(), &d))
    }
}

/// Could pattern `p` match a path strictly *under* directory `d` (i.e. `d/<more>`)?
fn can_match_under(p: &[&str], d: &[&str]) -> bool {
    match (p.first(), d.first()) {
        (None, _) => false, // pattern exhausted: matches only d itself, not under it
        (Some(&"**"), _) => true, // `**` absorbs the rest of d and can match deeper
        (Some(_), None) => true, // d exhausted, pattern has ≥1 more segment → matches deeper
        (Some(seg), Some(ds)) => wildcard_match(seg, ds) && can_match_under(&p[1..], &d[1..]),
    }
}

/// Match a `.dockerignore` glob against a context-relative path: `/`-separated segments,
/// `*`/`?` within a segment, `**` spanning segments. Matches the whole path (ancestor
/// directories are handled by the parent-state inheritance in `excluded`).
fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<&str> = pattern.split('/').collect();
    let n: Vec<&str> = path.split('/').collect();
    seg_match(&p, &n)
}

fn seg_match(p: &[&str], n: &[&str]) -> bool {
    match p.first() {
        None => n.is_empty(),
        Some(&"**") => (0..=n.len()).any(|i| seg_match(&p[1..], &n[i..])),
        Some(seg) => !n.is_empty() && wildcard_match(seg, n[0]) && seg_match(&p[1..], &n[1..]),
    }
}

/// Glob one path segment: `*` matches any run (no `/`), `?` one char.
fn wildcard_match(pat: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    // dp[i][j] = pat[i..] matches s[j..]
    let mut dp = vec![vec![false; s.len() + 1]; p.len() + 1];
    dp[p.len()][s.len()] = true;
    for i in (0..p.len()).rev() {
        for j in (0..=s.len()).rev() {
            dp[i][j] = match p[i] {
                '*' => dp[i + 1][j] || (j < s.len() && dp[i][j + 1]),
                '?' => j < s.len() && dp[i + 1][j + 1],
                c => j < s.len() && s[j] == c && dp[i + 1][j + 1],
            };
        }
    }
    dp[0][0]
}

#[cfg(test)]
mod tests {
    use super::{Ignore, glob_match};
    use std::path::Path;

    #[test]
    fn an_unreadable_file_is_an_error_not_an_empty_one() {
        let root = std::env::temp_dir().join(format!("vk-ignore-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert!(
            !Ignore::load(&root)
                .unwrap()
                .excluded(&root.join("a"), false)
        );
        let file = root.join(".dockerignore");
        std::fs::write(&file, "\u{feff}secret\n").unwrap();
        let ig = Ignore::load(&root).unwrap();
        assert!(ig.excluded(&root.join("secret"), false));
        // Latin-1
        std::fs::write(&file, b"# priv\xe9\nsecret\n").unwrap();
        let err = format!("{:#}", Ignore::load(&root).err().unwrap());
        assert!(err.contains(".dockerignore"), "{err}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// An entry reached without its ancestors, as a wildcard match is, inherits their state.
    #[test]
    fn parent_excluded_folds_from_the_root() {
        let root = std::env::temp_dir().join(format!("vk-ignore-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for f in ["secrets/key", "secrets/public/key", "open/key"] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, f).unwrap();
        }
        std::fs::write(root.join(".dockerignore"), "secrets\n!secrets/public\n").unwrap();
        let ig = Ignore::load(&root).unwrap();
        let key = root.join("secrets/key");
        assert!(ig.parent_excluded(&key));
        assert!(
            !ig.excluded(&key, false),
            "the leaf alone matches no pattern"
        );
        assert!(ig.excluded(&key, ig.parent_excluded(&key)));
        assert!(
            ig.included_entries_below(&key, false, ig.parent_excluded(&key))
                .is_empty()
        );
        let public = root.join("secrets/public/key");
        assert!(
            !ig.parent_excluded(&public),
            "re-included by `!secrets/public`"
        );
        assert!(!ig.parent_excluded(&root.join("open/key")));
        assert!(!ig.parent_excluded(&root.join("secrets")));
        assert!(!ig.parent_excluded(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `*` and `**` exclude every entry of the context but not the context root, so the walk still
    /// finds the entries that a `!` pattern re-includes.
    #[test]
    fn patterns_never_exclude_the_context_root() {
        let root = std::env::temp_dir().join(format!("vk-ignore-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for f in ["conf", "other", "dir/keep", "dir/drop"] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, f).unwrap();
        }
        for all in ["*", "**"] {
            let entries = |rest: &str| {
                std::fs::write(root.join(".dockerignore"), format!("{all}\n{rest}")).unwrap();
                let ig = Ignore::load(&root).unwrap();
                assert!(!ig.excluded(&root, false), "{all}");
                assert_eq!(ig.could_reinclude_under(&root), !rest.is_empty(), "{all}");
                (ig.included_entries(&root, false).into_iter())
                    .map(|p| p.strip_prefix(&root).unwrap().to_path_buf())
                    .collect::<Vec<_>>()
            };
            assert_eq!(entries(""), Vec::<std::path::PathBuf>::new(), "{all}");
            assert_eq!(entries("!conf\n"), [Path::new("conf")], "{all}");
            assert_eq!(
                entries("!dir/keep\n"),
                [Path::new("dir"), Path::new("dir/keep")],
                "{all}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dockerignore_glob_patterns() {
        // patterns from the wab .dockerignore (leading '/' already stripped on load)
        assert!(glob_match("fat_tool/target", "fat_tool/target"));
        assert!(!glob_match("fat_tool/target", "fat_tool/src"));
        assert!(glob_match(
            "debian-repository/*-pool",
            "debian-repository/bookworm-pool"
        ));
        assert!(!glob_match(
            "debian-repository/*-pool",
            "debian-repository/pool"
        ));
        // `*` does not cross a path separator
        assert!(!glob_match(
            "debian-repository/*-pool",
            "debian-repository/a/b-pool"
        ));
        // `**` spans any number of segments (including zero)
        assert!(glob_match("task/**/*_test.go", "task/a/b/x_test.go"));
        assert!(glob_match("task/**/*_test.go", "task/x_test.go"));
        assert!(!glob_match("task/**/*_test.go", "task/x.go"));
        assert!(glob_match("task/**/.*", "task/a/.hidden"));
        assert!(glob_match("tests", "tests"));
        assert!(!glob_match("tests", "tests2"));
        // `?` matches exactly one char
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
    }

    /// Cases ported from moby's pattern matcher (github.com/moby/patternmatcher,
    /// `matchers_test.go` `TestWildcardMatches`/`TestMatches`) — the full-path-match
    /// subset that applies to our `glob_match`. Negation (`!`) and directory-prefix
    /// matching (a pattern matching an ancestor dir) are out of scope here: we don't
    /// support `!`, and the copy walk handles ancestor dirs by checking each as it
    /// descends, so `glob_match` only needs whole-path semantics.
    #[test]
    fn moby_patternmatcher_cases() {
        let yes: &[(&str, &str)] = &[
            ("**", "file"),
            ("**", "dir/file"),
            ("**/**", "dir/file"),
            ("dir/**", "dir/file"),
            ("dir/**", "dir/dir2/file"),
            ("**/file", "file"),
            ("**/file", "dir/file"),
            ("**/file", "dir/dir/file"),
            ("**/dir2/*", "dir/dir2/file"),
            ("**/dir2/**", "dir/dir2/dir3/file"),
            ("abc.def", "abc.def"),
            ("a*/b", "a/b"),
            ("a*/b", "abc/b"),
            ("a*b*c*d*e*/f", "axbxcxdxe/f"),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/f"),
            ("a*b?c*x", "abxbbxdbxebxczzx"),
            ("*.txt", "file.txt"),
            ("*", "any"),
            ("*/*", "a/b"),
            ("?", "a"),
        ];
        let no: &[(&str, &str)] = &[
            ("a*/b", "a/c"),
            ("a*b?c*x", "abxbbxdbxebxczzy"),
            ("*.txt", "dir/file.txt"), // `*` does not cross `/`
            ("?", "ab"),
            ("abc", "abcd"),
        ];
        for (p, path) in yes {
            assert!(glob_match(p, path), "expected {p:?} to match {path:?}");
        }
        for (p, path) in no {
            assert!(!glob_match(p, path), "expected {p:?} NOT to match {path:?}");
        }
    }
}
