//! Dockerfile `COPY` and `ADD` use BuildKit's Go `filepath.Match` syntax from the first
//! wildcard component onward: `*`, `?`, `[...]` ranges and classes, `^` negation and `\`
//! escapes. The host keys the build cache on the same matches the guest copies.

use std::path::{Component, Path, PathBuf};

/// Whether `s` holds an unescaped `*`, `?` or `[`: what makes BuildKit treat a source as a
/// pattern rather than a path.
pub fn has_wildcards(s: &str) -> bool {
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '*' | '?' | '[' => return true,
            _ => {}
        }
    }
    false
}

/// `src` taken relative to a root and cleaned lexically, as BuildKit cleans a source: `.`
/// dropped, `..` resolved, never above the root, a leading `/` meaning the root. Empty for the
/// root itself.
pub fn clean(src: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in src.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            _ => out.push(c),
        }
    }
    out.join("/")
}

/// `name` as a pattern that matches exactly that name: each `*`, `?`, `[` and `\` in a class
/// of its own (`[[]`), the escape the Dockerfile reference gives for a literal bracket.
pub fn escape(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '*' | '?' | '[' => {
                out.push('[');
                out.push(c);
                out.push(']');
            }
            '\\' => out.push_str("[\\\\]"),
            _ => out.push(c),
        }
    }
    out
}

/// Return sorted matches beneath `root` for the [`clean`]ed pattern. Without wildcards,
/// return the named path even if it is missing.
///
/// As in BuildKit's `ResolveWildcards`, [`resolve_beneath`] resolves the literal prefix
/// verbatim, including backslashes. [`path_match`] matches paths relative to that prefix.
/// `*` and `?` stop at `/`. The walk returns matched symlinks as links and skips the
/// contents of matched directories, which the caller copies whole. A malformed pattern
/// or a missing or non-directory prefix yields no matches. The walk skips non-UTF-8 names
/// that BuildKit can match and searches only as deep as the pattern's component count.
pub fn expand_under(root: &Path, pattern: &str) -> std::io::Result<Vec<PathBuf>> {
    let text = clean(pattern);
    if !has_wildcards(&text) {
        return Ok(vec![root.join(text)]);
    }
    let mut prefix: Vec<&str> = Vec::new();
    let mut rest: Vec<&str> = Vec::new();
    for comp in text.split('/') {
        if rest.is_empty() && !has_wildcards(comp) {
            prefix.push(comp);
        } else {
            rest.push(comp);
        }
    }
    let base = resolve_beneath(root, &prefix)?;
    match std::fs::metadata(&base) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Ok(Vec::new()),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ENOTDIR) =>
        {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e),
    }
    let pattern = rest.join("/");
    if path_match(&pattern, "").is_none() {
        return Ok(Vec::new());
    }
    // A component of the split pattern that is malformed on its own holds part of a class
    // or an escape that spans a `/`, which only the whole pattern can match.
    let split = rest.iter().all(|c| path_match(c, "").is_some());
    let walk = Walk {
        pattern: &pattern,
        comps: split.then_some(rest.as_slice()),
        depth: rest.len(),
    };
    let mut out = Vec::new();
    walk.dir(&base, "", 0, &mut out)?;
    Ok(out)
}

/// A literal source `src` (no wildcards) below `root`, as the copy reads it: [`clean`]ed,
/// its directories resolved with [`resolve_beneath`]. A final symlink is the source itself,
/// unless `src` ends with `/` or `/.`, which resolves it too.
pub fn resolve_source(root: &Path, src: &str) -> std::io::Result<PathBuf> {
    let rel = clean(src);
    let comps: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    let follow = src.ends_with('/') || src.ends_with("/.");
    match comps.split_last() {
        None => Ok(root.to_path_buf()),
        Some((last, dirs)) if !follow => Ok(resolve_beneath(root, dirs)?.join(last)),
        Some(_) => resolve_beneath(root, &comps),
    }
}

/// `root` joined with `comps`, each symlink among them replaced by its target, as containerd's
/// `fs.RootPath` resolves a path: an absolute target counts from `root` and `..` stops there.
/// A component that does not exist, or is below a file, is kept as spelled.
pub fn resolve_beneath(root: &Path, comps: &[&str]) -> std::io::Result<PathBuf> {
    // The same bound as Linux's MAXSYMLINKS.
    const MAX_LINKS: usize = 40;
    let mut resolved: Vec<std::ffi::OsString> = Vec::new();
    let mut pending: std::collections::VecDeque<std::ffi::OsString> =
        comps.iter().map(std::ffi::OsString::from).collect();
    let mut links = 0;
    while let Some(comp) = pending.pop_front() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            continue;
        }
        let path: PathBuf = std::iter::once(root.as_os_str())
            .chain(resolved.iter().map(|c| c.as_os_str()))
            .chain(std::iter::once(comp.as_os_str()))
            .collect();
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(std::io::Error::from_raw_os_error(libc::ELOOP));
                }
                let target = std::fs::read_link(&path)?;
                if target.is_absolute() {
                    resolved.clear();
                }
                for c in target.components().rev() {
                    if let Component::Normal(_) | Component::ParentDir = c {
                        pending.push_front(c.as_os_str().to_os_string());
                    }
                }
            }
            Ok(_) => resolved.push(comp),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(libc::ENOTDIR) =>
            {
                resolved.push(comp)
            }
            Err(e) => return Err(e),
        }
    }
    let mut out = root.to_path_buf();
    out.extend(resolved);
    Ok(out)
}

/// The walk below a pattern's literal prefix.
struct Walk<'a> {
    /// The pattern after the prefix, matched against each entry's path below the prefix.
    pattern: &'a str,
    /// Its components, when each is well-formed on its own: a directory is searched only
    /// when its name matches the component at its depth.
    comps: Option<&'a [&'a str]>,
    depth: usize,
}

impl Walk<'_> {
    /// Match the entries of `dir`, at `rel` and `level` components below the prefix.
    fn dir(
        &self,
        dir: &Path,
        rel: &str,
        level: usize,
        out: &mut Vec<PathBuf>,
    ) -> std::io::Result<()> {
        let mut entries = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            // A name that is not UTF-8 cannot be matched against the pattern's characters.
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let path = entry.path();
            let rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            // BuildKit walks to arbitrary depth. Here a match must fit the pattern's
            // component count, so `a[^x]b` cannot reach `a/b` even though Go's class
            // matches the slash. When each component is valid on its own, a directory
            // must match its component before its children can match.
            if path_match(self.pattern, &rel) == Some(true) {
                out.push(path);
            } else if level + 1 < self.depth
                && self.comps.is_none_or(|c| {
                    c.get(level)
                        .is_some_and(|c| path_match(c, &name) == Some(true))
                })
                && entry.file_type()?.is_dir()
            {
                self.dir(&path, &rel, level + 1, out)?;
            }
        }
        Ok(())
    }
}

/// Go's `filepath.Match` on Unix: whether `name` matches the shell pattern `pattern` in
/// full, or `None` when the pattern is malformed (`ErrBadPattern`).
pub fn path_match(pattern: &str, name: &str) -> Option<bool> {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    match_chars(&pattern, &name)
}

fn match_chars(mut pattern: &[char], mut name: &[char]) -> Option<bool> {
    'pattern: while !pattern.is_empty() {
        let (star, chunk, rest) = scan_chunk(pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            // A trailing `*` matches the rest of the name, short of a separator.
            return Some(!name.contains(&'/'));
        }
        if let Some(t) = match_chunk(chunk, name)?
            && (t.is_empty() || !pattern.is_empty())
        {
            name = t;
            continue;
        }
        if star {
            // Look for a match after skipping i+1 characters, never a separator.
            let mut i = 0;
            while i < name.len() && name[i] != '/' {
                if let Some(t) = match_chunk(chunk, &name[i + 1..])? {
                    // The last chunk must match the rest of the name.
                    if pattern.is_empty() && !t.is_empty() {
                        i += 1;
                        continue;
                    }
                    name = t;
                    continue 'pattern;
                }
                i += 1;
            }
        }
        // Report a malformed pattern even past the point of failure.
        while !pattern.is_empty() {
            let (_, chunk, rest) = scan_chunk(pattern);
            match_chunk(chunk, &[])?;
            pattern = rest;
        }
        return Some(false);
    }
    Some(name.is_empty())
}

/// Split off the leading run of `*`s and the chunk up to the next unbracketed `*`.
fn scan_chunk(pattern: &[char]) -> (bool, &[char], &[char]) {
    let mut p = pattern;
    let mut star = false;
    while p.first() == Some(&'*') {
        p = &p[1..];
        star = true;
    }
    let mut in_range = false;
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '\\' => {
                if i + 1 < p.len() {
                    i += 1;
                }
            }
            '[' => in_range = true,
            ']' => in_range = false,
            '*' if !in_range => break,
            _ => {}
        }
        i += 1;
    }
    (star, &p[..i], &p[i..])
}

/// Match `chunk` (no `*`) against the start of `s`: the rest of `s` when it matches,
/// `Some(None)` when it does not, `None` when the chunk is malformed.
fn match_chunk<'a>(chunk: &[char], s: &'a [char]) -> Option<Option<&'a [char]>> {
    let mut chunk = chunk;
    let mut s = s;
    // Keep parsing after a failure, so a malformed class is still reported.
    let mut failed = false;
    while let Some(&c) = chunk.first() {
        if !failed && s.is_empty() {
            failed = true;
        }
        match c {
            '[' => {
                let r = if failed {
                    None
                } else {
                    let r = s[0];
                    s = &s[1..];
                    Some(r)
                };
                chunk = &chunk[1..];
                let negated = chunk.first() == Some(&'^');
                if negated {
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut ranges = 0;
                loop {
                    if chunk.first() == Some(&']') && ranges > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let (lo, rest) = get_esc(chunk)?;
                    chunk = rest;
                    let mut hi = lo;
                    if chunk.first() == Some(&'-') {
                        let (h, rest) = get_esc(&chunk[1..])?;
                        hi = h;
                        chunk = rest;
                    }
                    if r.is_some_and(|r| lo <= r && r <= hi) {
                        matched = true;
                    }
                    ranges += 1;
                }
                if matched == negated {
                    failed = true;
                }
            }
            '?' => {
                if !failed {
                    if s[0] == '/' {
                        failed = true;
                    }
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
            _ => {
                let lit = if c == '\\' {
                    chunk = &chunk[1..];
                    *chunk.first()?
                } else {
                    c
                };
                if !failed {
                    if s[0] != lit {
                        failed = true;
                    }
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    Some((!failed).then_some(s))
}

/// One possibly escaped character of a `[...]` class, and the rest of the chunk; `None` for
/// a malformed class (empty, an unescaped `-` or `]` in that place, or unterminated).
pub(crate) fn get_esc(chunk: &[char]) -> Option<(char, &[char])> {
    let mut chunk = chunk;
    match chunk.first()? {
        '-' | ']' => return None,
        '\\' => chunk = &chunk[1..],
        _ => {}
    }
    let (&r, rest) = chunk.split_first()?;
    if rest.is_empty() {
        return None;
    }
    Some((r, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's `path/filepath` `matchTests` (match_test.go), every case.
    #[test]
    fn path_match_follows_go_filepath_match() {
        let ok = |p: &str, s: &str, want: bool| {
            assert_eq!(path_match(p, s), Some(want), "Match({p:?}, {s:?})");
        };
        let bad = |p: &str, s: &str| {
            assert_eq!(
                path_match(p, s),
                None,
                "Match({p:?}, {s:?}) is ErrBadPattern"
            );
        };
        ok("abc", "abc", true);
        ok("*", "abc", true);
        ok("*c", "abc", true);
        ok("a*", "a", true);
        ok("a*", "abc", true);
        ok("a*", "ab/c", false);
        ok("a*/b", "abc/b", true);
        ok("a*/b", "a/c/b", false);
        ok("a*b*c*d*e*/f", "axbxcxdxe/f", true);
        ok("a*b*c*d*e*/f", "axbxcxdxexxx/f", true);
        ok("a*b*c*d*e*/f", "axbxcxdxe/xxx/f", false);
        ok("a*b*c*d*e*/f", "axbxcxdxexxx/fff", false);
        ok("a*b?c*x", "abxbbxdbxebxczzx", true);
        ok("a*b?c*x", "abxbbxdbxebxczzy", false);
        ok("ab[c]", "abc", true);
        ok("ab[b-d]", "abc", true);
        ok("ab[e-g]", "abc", false);
        ok("ab[^c]", "abc", false);
        ok("ab[^b-d]", "abc", false);
        ok("ab[^e-g]", "abc", true);
        ok("a\\*b", "a*b", true);
        ok("a\\*b", "ab", false);
        ok("a?b", "a☺b", true);
        ok("a[^a]b", "a☺b", true);
        ok("a???b", "a☺b", false);
        ok("a[^a][^a][^a]b", "a☺b", false);
        ok("[a-ζ]*", "α", true);
        ok("*[a-ζ]", "A", false);
        ok("a?b", "a/b", false);
        ok("a*b", "a/b", false);
        ok("[\\]a]", "]", true);
        ok("[\\-]", "-", true);
        ok("[x\\-]", "x", true);
        ok("[x\\-]", "-", true);
        ok("[x\\-]", "z", false);
        ok("[\\-x]", "x", true);
        ok("[\\-x]", "-", true);
        ok("[\\-x]", "a", false);
        bad("[]a]", "]");
        bad("[-]", "-");
        bad("[x-]", "x");
        bad("[x-]", "-");
        bad("[x-]", "z");
        bad("[-x]", "x");
        bad("[-x]", "-");
        bad("[-x]", "a");
        bad("\\", "a");
        bad("[a-b-c]", "a");
        bad("[", "a");
        bad("[^", "a");
        bad("[^bc", "a");
        bad("a[", "a");
        bad("a[", "ab");
        bad("a[", "x");
        bad("a/b[", "x");
        ok("*x", "xxx", true);
    }

    #[test]
    fn has_wildcards_skips_escapes() {
        assert!(has_wildcards("etc/ssh/ssh_host_*"));
        assert!(has_wildcards("index.?s"));
        assert!(has_wildcards("arr[[]0].txt"));
        assert!(!has_wildcards("plain/path.txt"));
        assert!(!has_wildcards("a\\*b"));
    }

    fn tree(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vk-copyglob-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for f in [
            "etc/ssh/ssh_host_rsa_key",
            "etc/ssh/ssh_host_rsa_key.pub",
            "etc/ssh/sshd_config",
            "etc/ssh/ssh_host_dir/inner",
            "a/x/c",
            "a/y/c",
            "a/y/d",
            "a/z/sub/c",
            "arr[0].txt",
        ] {
            let p = d.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, f).unwrap();
        }
        d
    }

    fn rels(root: &Path, got: Vec<PathBuf>) -> Vec<String> {
        got.iter()
            .map(|p| p.strip_prefix(root).unwrap().to_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn expand_matches_from_the_first_wildcard_component() {
        let d = tree("expand");
        let ex = |p: &str| rels(&d, expand_under(&d, p).unwrap());
        // A matched directory is one entry: it is copied whole, not searched.
        assert_eq!(
            ex("etc/ssh/ssh_host_*"),
            [
                "etc/ssh/ssh_host_dir",
                "etc/ssh/ssh_host_rsa_key",
                "etc/ssh/ssh_host_rsa_key.pub"
            ]
        );
        // A wildcard in a middle component; `*` never spans a `/`.
        assert_eq!(ex("a/*/c"), ["a/x/c", "a/y/c"]);
        assert_eq!(ex("*/y/?"), ["a/y/c", "a/y/d"]);
        // A class escapes a literal bracket, as the Dockerfile reference shows.
        assert_eq!(ex("arr[[]0].txt"), ["arr[0].txt"]);
        assert_eq!(ex(&escape("arr[0].txt")), ["arr[0].txt"]);
        // No match is an empty list, not an error.
        assert!(ex("etc/ssh/nothing*").is_empty());
        // A malformed pattern matches nothing.
        assert!(ex("etc/ssh/ssh_host_[").is_empty());
        // Without wildcards, the path itself, existing or not.
        assert_eq!(ex("etc/ssh/absent"), ["etc/ssh/absent"]);
        // A literal prefix that does not exist matches nothing.
        assert!(ex("a/nodir/*").is_empty());
        // A literal prefix that is a file matches nothing.
        assert!(ex("etc/ssh/sshd_config/*").is_empty());
        assert!(ex("etc/ssh/sshd_config/sub/*").is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn expand_cleans_dots_and_stays_under_the_root() {
        let d = tree("dots");
        let ex = |p: &str| rels(&d, expand_under(&d, p).unwrap());
        // `..` stops at the root: `../*` lists the root, never its parent.
        assert_eq!(ex("../*"), ex("*"));
        assert_eq!(ex("../*"), ["a", "arr[0].txt", "etc"]);
        assert_eq!(ex("/../../a/*"), ["a/x", "a/y", "a/z"]);
        // Cleaned before splitting: `.` is dropped, `..` undoes the wildcard component.
        assert_eq!(ex("*/./x"), ["a/x"]);
        assert_eq!(ex("./a/*/./c"), ["a/x/c", "a/y/c"]);
        assert_eq!(ex("*/../a/x/*"), ["a/x/c"]);
        assert_eq!(clean("*/../x"), "x");
        assert_eq!(clean("/a/./b/../../../c/"), "c");
        assert_eq!(clean("."), "");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn expand_matches_dotfiles_and_symlinks_without_following_them() {
        use std::os::unix::fs::symlink;
        let d = tree("links");
        std::fs::write(d.join("a/.hidden"), "h").unwrap();
        // A symlinked directory is an entry: matched as the link, never searched.
        symlink("x", d.join("a/linkdir")).unwrap();
        symlink("/nowhere", d.join("a/dangling")).unwrap();
        let ex = |p: &str| rels(&d, expand_under(&d, p).unwrap());
        // `*` matches a leading dot, as Go's filepath.Match does.
        assert_eq!(
            ex("a/*"),
            ["a/.hidden", "a/dangling", "a/linkdir", "a/x", "a/y", "a/z"]
        );
        assert_eq!(ex("a/*/c"), ["a/x/c", "a/y/c"]);
        let got = expand_under(&d, "a/link*").unwrap();
        assert!(got[0].symlink_metadata().unwrap().file_type().is_symlink());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn expand_resolves_prefix_symlinks_under_the_root() {
        use std::os::unix::fs::symlink;
        let d = tree("prefix-links");
        // An absolute target counts from the root, not from `/`.
        symlink("/a", d.join("abs")).unwrap();
        symlink("../../../a/y", d.join("etc/up")).unwrap();
        symlink("/etc", d.join("hostetc")).unwrap();
        let ex = |p: &str| rels(&d, expand_under(&d, p).unwrap());
        assert_eq!(ex("abs/*/c"), ["a/x/c", "a/y/c"]);
        // `..` in a target stops at the root.
        assert_eq!(ex("etc/up/?"), ["a/y/c", "a/y/d"]);
        // `/etc` is the root's `etc`, never the host's.
        assert_eq!(ex("hostetc/ssh/sshd_*"), ["etc/ssh/sshd_config"]);
        // A loop is an error, not a hang.
        symlink("loop", d.join("loop")).unwrap();
        assert!(expand_under(&d, "loop/*").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A directory is searched only when its name matches the pattern's component at its
    /// depth, unless a class or an escape spans a `/`: the matches are the same either way.
    #[test]
    fn expand_prunes_directories_by_component() {
        let d = tree("prune");
        let ex = |p: &str| rels(&d, expand_under(&d, p).unwrap());
        assert_eq!(ex("[ab]/[xy]/c"), ["a/x/c", "a/y/c"]);
        assert_eq!(ex("a/[^y]/*"), ["a/x/c", "a/z/sub"]);
        assert!(ex("e*/x/*").is_empty());
        // `[/]` matches a `/` in Go: split at it, its halves are malformed, so the walk
        // matches the whole pattern instead.
        std::fs::create_dir_all(d.join("q/r")).unwrap();
        std::fs::write(d.join("q/r/f"), "f").unwrap();
        assert_eq!(ex("q[/]r/*"), ["q/r/f"]);
        assert_eq!(ex("*/r\\/f"), ["q/r/f"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A literal source resolves its directories' symlinks under the root; a final symlink
    /// stays the source unless spelled with a trailing `/` or `/.`.
    #[test]
    fn resolve_source_stays_under_the_root() {
        use std::os::unix::fs::symlink;
        let d = tree("literal");
        symlink("/a", d.join("abs")).unwrap();
        symlink("../../../etc", d.join("a/up")).unwrap();
        let res = |s: &str| resolve_source(&d, s).unwrap();
        assert_eq!(res("abs/x/c"), d.join("a/x/c"));
        assert_eq!(res("a/up/ssh"), d.join("etc/ssh"));
        assert_eq!(res("../../abs/y"), d.join("a/y"));
        assert_eq!(res("abs"), d.join("abs"));
        assert_eq!(res("abs/"), d.join("a"));
        assert_eq!(res("a/up/."), d.join("etc"));
        assert_eq!(res("."), d);
        assert_eq!(res("/"), d);
        assert_eq!(res("abs/absent/f"), d.join("a/absent/f"));
        symlink("loop", d.join("loop")).unwrap();
        assert!(resolve_source(&d, "loop/f").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn expand_keeps_an_escaped_prefix_verbatim() {
        let d = tree("escaped");
        // As BuildKit's splitWildcards: a component whose wildcards are all escaped is part
        // of the literal prefix, its `\` included.
        let dir = d.join("q\\*d");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), "f").unwrap();
        assert_eq!(rels(&d, expand_under(&d, "q\\*d/*").unwrap()), ["q\\*d/f"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn escape_brackets_every_wildcard() {
        assert_eq!(escape("plain.txt"), "plain.txt");
        assert_eq!(escape("a[0]*?\\b"), "a[[]0][*][?][\\\\]b");
        for name in ["a[0]", "*", "x?y", "back\\slash", "[^a]"] {
            assert_eq!(path_match(&escape(name), name), Some(true), "{name}");
        }
    }
}
