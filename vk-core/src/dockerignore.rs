//! `.dockerignore` matching. The host uses it to hash the files that a build step reads from its
//! context and to hide the others from the guest; `vk-agent build` uses it to choose what it sends
//! to the host. It follows moby's `patternmatcher`: patterns apply in order and the last one that
//! applies decides, so a `!pattern` re-includes. [`Patterns::state`] tells when a pattern applies.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::copyglob::get_esc;

/// The patterns of a `.dockerignore`, in the order of the file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Patterns(Vec<Pattern>);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pattern {
    /// `!…`: the pattern re-includes what it matches.
    negated: bool,
    glob: Glob,
}

/// What the patterns say of a path. The entries of a directory inherit its state: a pattern that
/// applied to a directory also applies to everything below it. The default is the state of the
/// context root, which no pattern matches.
#[derive(Clone, Debug, Default)]
pub struct State {
    /// For each pattern, whether it applied to the path or to a directory above it. Empty means
    /// that none did.
    matched: Vec<bool>,
    excluded: bool,
}

impl State {
    pub fn excluded(&self) -> bool {
        self.excluded
    }
}

impl Patterns {
    /// Load `<context>/.dockerignore`. Without that file, there are no patterns. If the file cannot
    /// be read or holds an invalid pattern, return an error rather than show what it excludes.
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

    /// The state of `rel`, a path relative to the context root, whose parent directory has the
    /// state `parent`.
    pub fn state(&self, rel: &str, parent: &State) -> State {
        let mut state = State {
            matched: vec![false; self.0.len()],
            excluded: false,
        };
        for (i, pattern) in self.0.iter().enumerate() {
            let inherited = parent.matched.get(i).copied().unwrap_or_default();
            // As in moby, a pattern that would change nothing for this path is not evaluated, and
            // does not apply to the entries below: with `*`, `!dir/x` and `dir`, in that order,
            // `dir/x` stays included.
            if inherited || (pattern.negated == state.excluded && pattern.glob.matches(rel)) {
                state.matched[i] = true;
                state.excluded = !pattern.negated;
            }
        }
        state
    }

    /// The state of `rel`, or `None` if the build does not see `rel`. A build sees what is not
    /// excluded, and also an excluded directory if a `!` pattern could match something below it,
    /// even when the directory holds no such entry.
    pub fn visible(&self, rel: &str, parent: &State, is_dir: bool) -> Option<State> {
        let state = self.state(rel, parent);
        (!state.excluded || (is_dir && self.could_reinclude_under(rel))).then_some(state)
    }

    /// Whether a `!` pattern could match a path strictly below the directory `rel`.
    fn could_reinclude_under(&self, rel: &str) -> bool {
        (self.0.iter()).any(|p| p.negated && p.glob.could_match_under(rel))
    }
}

/// Tells whether a build sees a path, for a walk that does not keep the state of each directory.
pub struct View {
    patterns: Patterns,
    /// The last directory asked about, and its state: a walk asks about its entries in a row.
    last: Mutex<(String, State)>,
}

impl View {
    pub fn new(patterns: Patterns) -> Self {
        View {
            patterns,
            last: Mutex::default(),
        }
    }

    /// Whether a build sees `rel`, a path relative to the context root whose parent directory it
    /// sees.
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

    /// `path`'s context-relative form, or `None` if it is the root or not under it.
    fn rel<'a>(&self, path: &'a Path) -> Option<Cow<'a, str>> {
        let rel = path.strip_prefix(&self.root).ok()?.to_string_lossy();
        (!rel.is_empty()).then_some(rel)
    }

    /// [`Patterns::visible`] of `path`. The context root is always visible.
    pub fn visible(&self, path: &Path, parent: &State, is_dir: bool) -> Option<State> {
        match self.rel(path) {
            Some(rel) => self.patterns.visible(&rel, parent, is_dir),
            None => Some(parent.clone()),
        }
    }

    /// [`Self::visible`] of a `path` reached without its parent's state, as a wildcard match is.
    /// A symlink counts as a link.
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

    /// The entries a `COPY` of `start` reproduces (within the context root), as absolute paths,
    /// sorted: regular files, symlinks (listed, never followed) and directories, so a cache
    /// key over them tracks a link or a directory's mode, not just files' bytes. A `start`
    /// directory itself is left out, its contents listed: a COPY never stamps its own mode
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
        // COPY preserves the metadata of a directory it only traverses.
        if top.is_none() {
            out.push(path.to_path_buf());
        }
        for kid in rd.flatten() {
            self.collect(&kid.path(), &state, None, out);
        }
    }
}

/// `pattern` as Go's `filepath.Clean` spells it, without the leading `/`: `//`, `.` and `..` are
/// resolved. Empty for the context root.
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
    /// `**/`: any number of directories, none included. [`Token::InDirs`] always follows, which
    /// is where the match is while it consumes them.
    Dirs,
    InDirs,
    /// `[a-z]`, or `[^a-z]` when `negated`. As in moby, a negated class also matches `/`.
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

/// Match `tokens` against `text`. The result tells, for each index, whether the tokens before it can
/// match the whole text, so the last element tells whether the pattern matches.
fn run(tokens: &[Token], text: impl Iterator<Item = char>) -> Vec<bool> {
    // Reach `i`, and the tokens after it that can match nothing.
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

    /// Whether `file` excludes `path`, found through its parent directories.
    fn excludes(file: &str, path: &str) -> bool {
        let patterns = Patterns::parse(file).unwrap();
        let ends = path.match_indices('/').map(|(i, _)| i).chain([path.len()]);
        ends.fold(State::default(), |parent, end| {
            patterns.state(&path[..end], &parent)
        })
        .excluded()
    }

    /// The order of the questions does not change the answers.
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

    /// A `!` pattern that matches a directory re-includes what is below it, even if an earlier
    /// pattern matches these entries by themselves.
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

    /// Docker does not evaluate a pattern that would change nothing for a path: here `dir` for
    /// `dir`, which `*` already excludes. `dir` then does not apply to the entries of `dir`.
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

    /// Whole-path matches: cases from moby's pattern matcher (github.com/moby/patternmatcher,
    /// `patternmatcher_test.go`) and others. The tests above match through a parent directory.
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
