//! The host uses `.dockerignore` to hide excluded files from the guest and to select the files
//! to hash for each build step. `vk-agent build` uses the same rules to filter the context sent
//! to the host. As in moby's `patternmatcher`, patterns apply in order and the last one that
//! applies decides, so a `!pattern` re-includes. [`Patterns::state`] tells when a pattern applies.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::copyglob::get_esc;

/// Patterns in the order they appear in `.dockerignore`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Patterns(Vec<Pattern>);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pattern {
    /// `!…`: the pattern re-includes what it matches.
    negated: bool,
    glob: Glob,
}

/// Each path inherits the patterns that applied to its parent directory.
/// The default state represents the context root, which no pattern matches.
#[derive(Clone, Debug, Default)]
pub struct State {
    /// One flag per pattern that records whether the pattern applied to this path or an
    /// ancestor. An empty vector means no pattern applied.
    matched: Vec<bool>,
    excluded: bool,
}

impl State {
    pub fn excluded(&self) -> bool {
        self.excluded
    }
}

impl Patterns {
    /// Load `<context>/.dockerignore`. A missing file means no patterns. Fail on read errors or
    /// invalid patterns so the build cannot see files that should be excluded.
    pub fn load(context: &Path) -> Result<Self> {
        let path = context.join(".dockerignore");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        Self::parse(&text).with_context(|| path.display().to_string())
    }

    /// Parse the text of a `.dockerignore` as Docker does. A `#` starts a comment only at the
    /// start of a line. Each pattern is cleaned like a path, so `./conf/`, `/conf` and `a/../conf`
    /// all mean `conf`.
    pub fn parse(text: &str) -> Result<Self> {
        let mut patterns = Vec::new();
        // Windows editors may write a byte order mark.
        for line in text.trim_start_matches('\u{feff}').lines() {
            if line.starts_with('#') {
                continue;
            }
            let line = line.trim();
            let (negated, body) = match line.strip_prefix('!') {
                Some(rest) => (true, rest.trim()),
                None => (false, line),
            };
            let body = clean(body);
            // `.` and `/` name the context root, which no pattern matches.
            if body.is_empty() {
                continue;
            }
            let glob = Glob::parse(&body).with_context(|| {
                format!("invalid pattern `{line}`: write `\\[` for a literal `[`, `\\\\` for `\\`")
            })?;
            patterns.push(Pattern { negated, glob });
        }
        Ok(Patterns(patterns))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Compute the state of `rel` from its parent directory's state.
    /// `rel` is relative to the context root.
    pub fn state(&self, rel: &str, parent: &State) -> State {
        let mut state = State {
            matched: vec![false; self.0.len()],
            excluded: false,
        };
        for (i, pattern) in self.0.iter().enumerate() {
            let inherited = parent.matched.get(i).copied().unwrap_or_default();
            // As in moby, skip the glob check if the pattern cannot change the current state.
            // Children inherit only patterns that applied. With `*`, `!dir/x`, then `dir`,
            // `*` already excludes `dir`, so the last pattern leaves `dir/x` included.
            if inherited || (pattern.negated == state.excluded && pattern.glob.matches(rel)) {
                state.matched[i] = true;
                state.excluded = !pattern.negated;
            }
        }
        state
    }

    /// Return the state of `rel` if the build can see the path, or `None` otherwise.
    /// Included paths are visible. An excluded directory stays visible if a `!` pattern
    /// could match a descendant, even if the directory contains no matching entry.
    pub fn visible(&self, rel: &str, parent: &State, is_dir: bool) -> Option<State> {
        let state = self.state(rel, parent);
        (!state.excluded || (is_dir && self.could_reinclude_under(rel))).then_some(state)
    }

    /// Whether a `!` pattern could match a path strictly below the directory `rel`.
    fn could_reinclude_under(&self, rel: &str) -> bool {
        (self.0.iter()).any(|p| p.negated && p.glob.could_match_under(rel))
    }
}

/// Check path visibility when the caller does not track each directory's matching state.
pub struct View {
    patterns: Patterns,
    /// Cache the last parent directory's state for consecutive lookups of sibling entries.
    last: Mutex<(String, State)>,
}

impl View {
    pub fn new(patterns: Patterns) -> Self {
        View {
            patterns,
            last: Mutex::default(),
        }
    }

    /// Check whether the build can see `rel`. The path must be relative to the context root,
    /// and its parent directory must be visible.
    pub fn shows(&self, rel: &Path, is_dir: bool) -> bool {
        let dir = rel.parent().unwrap_or(rel).to_string_lossy();
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if last.0 != dir {
            let ends = dir.match_indices('/').map(|(i, _)| i).chain([dir.len()]);
            let state = ends.fold(State::default(), |parent, end| {
                self.patterns.state(&dir[..end], &parent)
            });
            *last = (dir.into_owned(), state);
        }
        let rel = rel.to_string_lossy();
        self.patterns.visible(&rel, &last.1, is_dir).is_some()
    }
}

/// A loaded `.dockerignore` and the context root that its patterns are relative to.
pub struct Ignore {
    root: PathBuf,
    patterns: Patterns,
}

impl Ignore {
    /// See [`Patterns::load`].
    pub fn load(root: &Path) -> Result<Self> {
        Ok(Ignore {
            root: root.to_path_buf(),
            patterns: Patterns::load(root)?,
        })
    }

    pub fn has_patterns(&self) -> bool {
        !self.patterns.is_empty()
    }

    /// The path relative to the context root, or `None` for the root and paths outside it.
    fn rel<'a>(&self, path: &'a Path) -> Option<Cow<'a, str>> {
        let rel = path.strip_prefix(&self.root).ok()?.to_string_lossy();
        (!rel.is_empty()).then_some(rel)
    }

    /// Apply [`Patterns::visible`] to `path`. The context root is always visible.
    pub fn visible(&self, path: &Path, parent: &State, is_dir: bool) -> Option<State> {
        match self.rel(path) {
            Some(rel) => self.patterns.visible(&rel, parent, is_dir),
            None => Some(parent.clone()),
        }
    }

    /// Walk from the context root to compute [`Self::visible`] when the parent's state
    /// is unknown, as for a wildcard match. Do not follow a final symlink.
    pub fn find(&self, path: &Path) -> Option<State> {
        let mut state = State::default();
        let Ok(rel) = path.strip_prefix(&self.root) else {
            return Some(state);
        };
        let mut at = self.root.clone();
        let mut names = rel.components().peekable();
        while let Some(name) = names.next() {
            at.push(name);
            let is_dir =
                names.peek().is_some() || std::fs::symlink_metadata(&at).is_ok_and(|m| m.is_dir());
            state = self.visible(&at, &state, is_dir)?;
        }
        Some(state)
    }

    /// List the entries `COPY` copies from `start` within the context, sorted by absolute
    /// path. Include regular files, symlinks and directories so the cache key can track link
    /// targets and directory modes as well as file contents. List nested symlinks without
    /// following them. For a directory, list only its contents. `COPY` never sets its mode
    /// or owner on the target. `follow_start` resolves `start` itself when it is a symlink, as
    /// the copy does for a source spelled `link/`.
    pub fn included_entries(&self, start: &Path, follow_start: bool) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let parent = match start.parent() {
            Some(parent) => self.find(parent),
            None => Some(State::default()),
        };
        if let Some(parent) = parent {
            self.collect(start, &parent, Some(follow_start), &mut out);
        }
        out.sort();
        out
    }

    /// `top` is `Some(follow_start)` for `start`, `None` beneath it.
    fn collect(&self, path: &Path, parent: &State, top: Option<bool>, out: &mut Vec<PathBuf>) {
        let md = match top {
            Some(true) => std::fs::metadata(path),
            _ => std::fs::symlink_metadata(path),
        };
        let Ok(md) = md else {
            return;
        };
        let Some(state) = self.visible(path, parent, md.is_dir()) else {
            return;
        };
        if !md.is_dir() {
            out.push(path.to_path_buf());
            return;
        }
        let Ok(rd) = std::fs::read_dir(path) else {
            return;
        };
        // COPY preserves metadata even for excluded directories on the way to included files.
        if top.is_none() {
            out.push(path.to_path_buf());
        }
        for kid in rd.flatten() {
            self.collect(&kid.path(), &state, None, out);
        }
    }
}

/// Resolve `//`, `.` and `..` as Go's `filepath.Clean` does, then remove the leading `/`.
/// The context root becomes an empty string.
fn clean(pattern: &str) -> String {
    let rooted = pattern.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in pattern.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if rooted => {}
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// A pattern matched against a whole path relative to the context root.
#[derive(Clone, Debug, Serialize, Deserialize)]
enum Glob {
    /// Without wildcards, one path.
    Path(String),
    Wild(Vec<Token>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Token {
    Char(char),
    /// `?`: one character, except `/`.
    One,
    /// `*`: any run of characters, without `/`.
    Run,
    /// `**` at the end: any run of characters.
    Rest,
    /// `**/` matches zero or more directories. The next token, [`Token::InDirs`],
    /// consumes the directory names and separators.
    Dirs,
    InDirs,
    /// `[a-z]`, or `[^a-z]` when `negated`. As in moby, a negated class matches `/`
    /// unless a range in the class includes `/`.
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Glob {
    /// `None` if the pattern is malformed.
    fn parse(pattern: &str) -> Option<Glob> {
        let pattern: Vec<char> = pattern.chars().collect();
        let is_plain = |rest: &[char]| !rest.iter().any(|c| "*?[]\\".contains(*c));
        let mut tokens = Vec::new();
        let mut rest = &pattern[..];
        while let [c, after @ ..] = rest {
            rest = after;
            match (c, after) {
                ('*', ['*', after @ ..]) => {
                    // As in moby, a leading `**` directly followed by a plain name matches any
                    // path that ends with that name.
                    let suffix = tokens.is_empty() && !after.starts_with(&['/']) && is_plain(after);
                    rest = after.strip_prefix(&['/']).unwrap_or(after);
                    if rest.is_empty() || suffix {
                        tokens.push(Token::Rest);
                    } else {
                        tokens.extend([Token::Dirs, Token::InDirs]);
                    }
                }
                ('*', _) => tokens.push(Token::Run),
                ('?', _) => tokens.push(Token::One),
                ('[', _) => {
                    let token;
                    (token, rest) = class(after)?;
                    tokens.push(token);
                }
                ('\\', [c, after @ ..]) => {
                    tokens.push(Token::Char(*c));
                    rest = after;
                }
                ('\\', []) => return None,
                (c, _) => tokens.push(Token::Char(*c)),
            }
        }
        let plain = |t: &Token| match t {
            Token::Char(c) => Some(*c),
            _ => None,
        };
        Some(match tokens.iter().map(plain).collect() {
            Some(path) => Glob::Path(path),
            None => Glob::Wild(tokens),
        })
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Glob::Path(p) => p == path,
            Glob::Wild(tokens) => run(tokens, path.chars())[tokens.len()],
        }
    }

    /// Whether a path strictly below the directory `dir` could match.
    fn could_match_under(&self, dir: &str) -> bool {
        match self {
            Glob::Path(p) => (p.strip_prefix(dir)).is_some_and(|rest| rest.starts_with('/')),
            Glob::Wild(tokens) => {
                run(tokens, dir.chars().chain(['/']))[..tokens.len()].contains(&true)
            }
        }
    }
}

/// Read the character class whose `[` precedes `rest`, and return what follows its `]`.
fn class(rest: &[char]) -> Option<(Token, &[char])> {
    let (negated, mut rest) = match rest {
        ['^', rest @ ..] => (true, rest),
        _ => (false, rest),
    };
    let mut ranges = Vec::new();
    loop {
        if let [']', rest @ ..] = rest
            && !ranges.is_empty()
        {
            return Some((Token::Class { negated, ranges }, rest));
        }
        let (low, high);
        (low, rest) = get_esc(rest)?;
        (high, rest) = match rest {
            ['-', rest @ ..] => get_esc(rest)?,
            _ => (low, rest),
        };
        if high < low {
            return None;
        }
        ranges.push((low, high));
    }
}

/// Result `i` is true if the first `i` tokens match all of `text`.
/// The last result covers the entire pattern.
fn run(tokens: &[Token], text: impl Iterator<Item = char>) -> Vec<bool> {
    // Mark `i` and every position reachable from `i` without consuming a character.
    fn reach(tokens: &[Token], at: &mut [bool], mut i: usize) {
        loop {
            at[i] = true;
            match tokens.get(i) {
                Some(Token::Run | Token::Rest) => i += 1,
                Some(Token::Dirs) => {
                    at[i + 1] = true;
                    i += 2;
                }
                _ => return,
            }
        }
    }
    let mut at = vec![false; tokens.len() + 1];
    let mut next = at.clone();
    reach(tokens, &mut at, 0);
    for c in text {
        next.fill(false);
        for (i, token) in tokens.iter().enumerate().filter(|(i, _)| at[*i]) {
            let (stay, advance) = match token {
                Token::Char(t) => (false, *t == c),
                Token::One => (false, c != '/'),
                Token::Run => (c != '/', false),
                Token::Rest => (true, false),
                Token::Dirs => (false, false),
                Token::InDirs => (true, c == '/'),
                Token::Class { negated, ranges } => {
                    let within = ranges.iter().any(|(low, high)| (*low..=*high).contains(&c));
                    (false, within != *negated)
                }
            };
            if stay {
                reach(tokens, &mut next, i);
            }
            if advance {
                reach(tokens, &mut next, i + 1);
            }
        }
        std::mem::swap(&mut at, &mut next);
        if !at.contains(&true) {
            break;
        }
    }
    at
}

#[cfg(test)]
mod tests {
    use super::{Glob, Ignore, Patterns, State};
    use std::path::Path;

    #[test]
    fn an_unreadable_file_is_an_error_not_an_empty_one() {
        let root = std::env::temp_dir().join(format!("vk-ignore-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert!(Ignore::load(&root).unwrap().find(&root.join("a")).is_some());
        let file = root.join(".dockerignore");
        std::fs::write(&file, "\u{feff}secret\n").unwrap();
        let ig = Ignore::load(&root).unwrap();
        assert!(ig.find(&root.join("secret")).is_none());
        // Latin-1
        std::fs::write(&file, b"# priv\xe9\nsecret\n").unwrap();
        let err = format!("{:#}", Ignore::load(&root).err().unwrap());
        assert!(err.contains(".dockerignore"), "{err}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// An entry reached without its ancestors, as a wildcard match is, inherits their state.
    #[test]
    fn find_starts_from_the_root() {
        let root = std::env::temp_dir().join(format!("vk-ignore-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for f in ["secrets/key", "secrets/public/key", "open/key"] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, f).unwrap();
        }
        std::fs::write(root.join(".dockerignore"), "secrets\n!secrets/public\n").unwrap();
        let ig = Ignore::load(&root).unwrap();
        let excluded = |rel: &str| ig.find(&root.join(rel)).map(|state| state.excluded());
        assert_eq!(excluded("secrets/key"), None);
        assert_eq!(
            excluded("secrets"),
            Some(true),
            "kept for `!secrets/public`"
        );
        assert_eq!(excluded("secrets/public/key"), Some(false));
        assert_eq!(excluded("open/key"), Some(false));
        assert_eq!(excluded(""), Some(false));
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
                assert!(ig.find(&root).is_some_and(|s| !s.excluded()), "{all}");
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

    /// Check whether `file` excludes `path`, applying the rules to each parent first.
    fn excludes(file: &str, path: &str) -> bool {
        let patterns = Patterns::parse(file).unwrap();
        let ends = path.match_indices('/').map(|(i, _)| i).chain([path.len()]);
        ends.fold(State::default(), |parent, end| {
            patterns.state(&path[..end], &parent)
        })
        .excluded()
    }

    /// A path's visibility must not depend on the order of lookups.
    #[test]
    fn a_view_shows_what_the_patterns_leave() {
        let patterns = Patterns::parse("**\n!dir\ndir/*.log\n!a/b/c").unwrap();
        // The VMM gets the patterns of the context share as JSON.
        let json = serde_json::to_string(&patterns).unwrap();
        let view = super::View::new(serde_json::from_str(&json).unwrap());
        for _ in 0..2 {
            for (path, is_dir, shown) in [
                ("dir", true, true),
                ("dir/x", false, true),
                ("dir/sub/x.log", false, true),
                ("dir/x.log", false, false),
                ("other", false, false),
                ("a", true, true),
                ("a", false, false),
                ("a/b", true, true),
                ("a/x", true, false),
                ("a/b/c", false, true),
            ] {
                assert_eq!(view.shows(Path::new(path), is_dir), shown, "{path}");
            }
        }
    }

    /// Re-including a directory also re-includes its contents, even when an earlier
    /// pattern matches individual files in the directory.
    #[test]
    fn a_re_included_directory_keeps_its_contents() {
        for all in ["**", "*\n**/*"] {
            let file = format!("{all}\n!dir\ndir/sub\n!dir/sub/keep");
            assert!(!excludes(&file, "dir/a/b"), "{all}");
            assert!(excludes(&file, "dir/sub/x"), "{all}");
            assert!(!excludes(&file, "dir/sub/keep/x"), "{all}");
            assert!(excludes(&file, "other/dir"), "{all}");
        }
    }

    /// Docker skips the final `dir` pattern because `*` already excludes `dir`.
    /// The skipped pattern cannot override `!dir/x`.
    #[test]
    fn a_pattern_that_changed_nothing_for_a_directory_does_not_apply_below_it() {
        assert!(!excludes("*\n!dir/x\ndir", "dir/x"));
        assert!(excludes("!dir/x\ndir", "dir/x"));
        assert!(excludes("*\n!dir/x\ndir/x", "dir/x"));
    }

    #[test]
    fn patterns_are_cleaned_like_paths() {
        for spelled in [
            "conf",
            "./conf",
            "/conf",
            "conf/",
            "//conf//",
            "a/../conf",
            "/../conf",
        ] {
            assert!(excludes(spelled, "conf"), "{spelled}");
            assert!(!excludes(&format!("*\n!{spelled}"), "conf/x"), "{spelled}");
            assert!(!excludes(&format!("*\n! {spelled}"), "conf/x"), "{spelled}");
        }
        for nothing in [".", "/", "!", "# conf", "../conf", ""] {
            assert!(!excludes(nothing, "conf"), "{nothing}");
        }
        // Docker takes `#` for a comment only at the start of a line.
        assert!(excludes(" # conf", "# conf"));
    }

    #[test]
    fn a_malformed_pattern_is_an_error() {
        for bad in ["a[", "a[]", "a[b", "[z-a]", "[a-]", "a\\"] {
            let err = Patterns::parse(&format!("ok\n{bad}\n")).unwrap_err();
            let err = err.to_string();
            assert!(
                err.starts_with(&format!("invalid pattern `{bad}`: ")),
                "{err}"
            );
        }
    }

    /// These whole-path cases include examples from `patternmatcher_test.go` in
    /// github.com/moby/patternmatcher. The tests above cover inherited matches.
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
            ("a/**/*_test.go", "a/b/c/x_test.go"),
            ("a/**/*_test.go", "a/x_test.go"),
            ("a/**/.*", "a/b/.hidden"),
            ("**file", "dir/myfile"),
            ("a**b", "a/x/b"),
            ("a**b", "ab"),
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
            ("a\\*b", "a*b"),
            ("a[b-d]e", "ace"),
            ("a[^b-d]e", "aze"),
            ("a[\\]]b", "a]b"),
            ("a[^a]b", "a☺b"),
            ("a\\\\", "a\\"),
            ("a.|)$(}+{bc", "a.|)$(}+{bc"),
        ];
        let no: &[(&str, &str)] = &[
            ("a*/b", "a/c"),
            ("a*b?c*x", "abxbbxdbxebxczzy"),
            ("*.txt", "dir/file.txt"), // `*` does not cross `/`
            ("?", "ab"),
            ("abc", "abcd"),
            ("**/.foo", "bar.foo"),
            ("dir/**", "dir"),
            ("a**b", "axb"),
            ("a\\*b", "axb"),
            ("a[b-d]e", "aze"),
            ("a[^b-d]e", "ace"),
            ("a/**/*_test.go", "a/x.go"),
        ];
        for (p, path) in yes {
            let glob = Glob::parse(p).unwrap();
            assert!(glob.matches(path), "expected {p:?} to match {path:?}");
        }
        for (p, path) in no {
            let glob = Glob::parse(p).unwrap();
            assert!(!glob.matches(path), "expected {p:?} NOT to match {path:?}");
        }
    }

    #[test]
    fn a_pattern_could_match_under_a_directory() {
        for (pattern, dir, could) in [
            ("a/b", "a", true),
            ("a/b", "a/b", false),
            ("a/b", "b", false),
            ("a/b", "ab", false),
            ("a/*/c", "a/x", true),
            ("a/*/c", "a/x/c", false),
            ("*.log", "a", false),
            ("**/keep", "a/b/c", true),
            ("a/**", "a", true),
            ("a/**", "b", false),
        ] {
            let glob = Glob::parse(pattern).unwrap();
            assert_eq!(glob.could_match_under(dir), could, "{pattern} below {dir}");
        }
    }
}
