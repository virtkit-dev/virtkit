//! Dockerfile variable interpolation: expand `$VAR` / `${VAR}` (and the
//! `${VAR:-word}` / `${VAR:+word}` and no-colon `-`/`+` forms) in instruction text
//! using the in-scope ARG + ENV values. `\$` is a literal `$`; an unset variable
//! expands to empty. Mirrors buildkit's `frontend/dockerfile/shell` expansion for the
//! forms our Dockerfiles use (no nested `${...}` inside a modifier word, no `${#x}` /
//! pattern ops — none appear in the survey).
//!
//! [`process_word`] applies BuildKit's quoting rules to ENV and LABEL pairs, ARG defaults,
//! WORKDIR, USER, COPY/ADD paths and EXPOSE ports. A single-quoted or escaped `$` stays
//! literal.
//!
//! A `RUN`'s shell/exec *command* is the one exception: like Docker (`RUN` is not in the
//! set of instructions that take environment replacement), it is left verbatim. The guest
//! shell expands a shell form, and nothing expands an exec form. The in-scope ARG+ENV are in
//! the RUN's environment instead (see the executor). Otherwise a shell loop variable like `${opt}` would be
//! substituted away to empty. Its `--mount` fields are still interpolated (those are
//! Dockerfile-level flags, not shell text).

use std::collections::BTreeMap;

use anyhow::{Result, bail};

use super::parser::{self, Cmdline, Instruction};

/// In-scope variables for interpolation (ARG ∪ ENV, ENV taking precedence on insert).
pub type Vars = BTreeMap<String, String>;

fn is_name_start(c: char) -> bool {
    c == '_' || c.is_ascii_alphabetic()
}

fn is_name_char(c: char) -> bool {
    c == '_' || c.is_ascii_alphanumeric()
}

/// Expand variable references in `s`.
pub fn interpolate(s: &str, vars: &Vars) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            // `\$` is a literal `$`; any other `\x` is kept verbatim.
            if chars.peek() == Some(&'$') {
                out.push('$');
                chars.next();
            } else {
                out.push('\\');
            }
            continue;
        }
        if c != '$' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('{') => {
                chars.next(); // consume '{'
                // scan to the matching '}', tracking nesting so a `${VAR:-${X}}` word
                // keeps its inner reference intact.
                let mut inner = String::new();
                let mut depth = 1u32;
                let mut closed = false;
                for ch in chars.by_ref() {
                    if ch == '{' {
                        depth += 1;
                    } else if ch == '}' {
                        depth -= 1;
                        if depth == 0 {
                            closed = true;
                            break;
                        }
                    }
                    inner.push(ch);
                }
                if closed {
                    out.push_str(&expand_braced(&inner, vars));
                } else {
                    out.push('$');
                    out.push('{');
                    out.push_str(&inner);
                }
            }
            Some(ch) if is_name_start(ch) => {
                let mut name = String::new();
                while let Some(&ch) = chars.peek() {
                    if is_name_char(ch) {
                        name.push(ch);
                        chars.next();
                    } else {
                        break;
                    }
                }
                out.push_str(vars.get(&name).map(String::as_str).unwrap_or(""));
            }
            _ => out.push('$'),
        }
    }
    out
}

/// Expand the inside of a `${…}`: a bare name, or `name`+op+`word` where op is one of
/// `:-` `:+` `-` `+`. The `word` is itself interpolated.
fn expand_braced(inner: &str, vars: &Vars) -> String {
    let name_end = inner
        .find(|c: char| !is_name_char(c))
        .unwrap_or(inner.len());
    let name = &inner[..name_end];
    let rest = &inner[name_end..];
    let val = vars.get(name).cloned();
    if rest.is_empty() {
        return val.unwrap_or_default();
    }
    let (colon, op_rest) = match rest.strip_prefix(':') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let (op, raw_word) = match op_rest.split_at(op_rest.chars().next().map_or(0, char::len_utf8)) {
        (op @ ("-" | "+"), word) => (op, word),
        _ => return val.unwrap_or_default(), // unknown modifier: treat as a plain ref
    };
    let word = interpolate(raw_word, vars);
    let set = val.is_some();
    let nonempty = val.as_deref().is_some_and(|v| !v.is_empty());
    match op {
        "-" => {
            let use_word = if colon { !nonempty } else { !set };
            if use_word {
                word
            } else {
                val.unwrap_or_default()
            }
        }
        "+" => {
            let present = if colon { nonempty } else { set };
            if present { word } else { String::new() }
        }
        _ => val.unwrap_or_default(),
    }
}

/// Expand variables as in [`interpolate`] and remove BuildKit quoting. Preserve whitespace
/// and single-quoted text. In double quotes, `escape` affects only `"`, `$` and itself.
/// Outside quotes it makes the next character literal. A trailing escape is dropped.
/// An unterminated quote or `${` is an error. Unlike BuildKit, [`interpolate`] and this
/// lexer leave positional and special parameters (`$1`, `$@`) literal.
pub fn process_word(word: &str, vars: &Vars, escape: char) -> Result<String> {
    Lexer::new(word, Some(vars), escape)
        .word(None)
        .map_err(|e| lex_error(word, e))
}

/// Name the word a lexing error is about. It can be an `ADD` URL with credentials.
fn lex_error(word: &str, e: anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!("{}: {e}", super::add::shown_source(word))
}

/// `word` with its quoting removed, or `None` when it refers to a variable.
pub fn literal_word(word: &str, escape: char) -> Result<Option<String>> {
    let mut lexer = Lexer::new(word, None, escape);
    let out = lexer.word(None).map_err(|e| lex_error(word, e))?;
    Ok((!lexer.refers).then_some(out))
}

/// Whether an unquoted `escape` in `word` has nothing to escape: it ends the word or precedes
/// a character other than itself, a quote, `$` or whitespace. Removing it is all it does
/// there, as in `C:\tools`.
pub fn drops_escape(word: &str, escape: char) -> Result<bool> {
    let mut lexer = Lexer::new(word, None, escape);
    lexer.word(None).map_err(|e| lex_error(word, e))?;
    Ok(lexer.drops_escape)
}

/// A cursor over one word. Without `vars`, lookups still set `refers` but return `None`.
struct Lexer<'a> {
    chars: Vec<char>,
    pos: usize,
    vars: Option<&'a Vars>,
    escape: char,
    refers: bool,
    /// See [`drops_escape`].
    drops_escape: bool,
}

impl<'a> Lexer<'a> {
    fn new(word: &str, vars: Option<&'a Vars>, escape: char) -> Self {
        Lexer {
            chars: word.chars().collect(),
            pos: 0,
            vars,
            escape,
            refers: false,
            drops_escape: false,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek();
        self.pos += usize::from(c.is_some());
        c
    }

    fn get(&mut self, name: &str) -> Option<String> {
        self.refers = true;
        self.vars.and_then(|v| v.get(name).cloned())
    }

    /// Read to `stop` (consumed) or the end of the word.
    fn word(&mut self, stop: Option<char>) -> Result<String> {
        let mut out = String::new();
        while let Some(c) = self.peek() {
            if Some(c) == stop {
                self.pos += 1;
                return Ok(out);
            }
            match c {
                '$' => out.push_str(&self.dollar()?),
                '\'' => out.push_str(&self.single()?),
                '"' => out.push_str(&self.double()?),
                _ => {
                    self.pos += 1;
                    if c == self.escape {
                        // a trailing escape escapes nothing and is dropped
                        let next = self.next();
                        self.drops_escape |= !next.is_some_and(|n| {
                            n == self.escape || matches!(n, '"' | '\'' | '$') || n.is_whitespace()
                        });
                        out.extend(next);
                    } else {
                        out.push(c);
                    }
                }
            }
        }
        match stop {
            Some(_) => bail!("missing '}}'"),
            None => Ok(out),
        }
    }

    fn single(&mut self) -> Result<String> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.next() {
                Some('\'') => return Ok(out),
                Some(c) => out.push(c),
                None => bail!("unterminated single quote"),
            }
        }
    }

    fn double(&mut self) -> Result<String> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => bail!("unterminated double quote"),
                Some('"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some('$') => out.push_str(&self.dollar()?),
                Some(c) => {
                    self.pos += 1;
                    match self.peek() {
                        Some(n) if c == self.escape && (n == '"' || n == '$' || n == c) => {
                            self.pos += 1;
                            out.push(n);
                        }
                        // the end of the word: the missing closing quote fails above
                        None if c == self.escape => {}
                        _ => out.push(c),
                    }
                }
            }
        }
    }

    /// `$name`, `${name}` or `${name<op>word}`, with the `$` next.
    fn dollar(&mut self) -> Result<String> {
        self.pos += 1;
        if self.peek() != Some('{') {
            if !self.peek().is_some_and(is_name_start) {
                return Ok("$".into());
            }
            let name = self.name();
            return Ok(self.get(&name).unwrap_or_default());
        }
        self.pos += 1;
        let name = self.name();
        let colon = self.peek() == Some(':');
        let op = self.chars.get(self.pos + usize::from(colon)).copied();
        match (self.peek(), op) {
            (Some('}'), _) => {
                self.pos += 1;
                Ok(self.get(&name).unwrap_or_default())
            }
            (Some(_), Some(op @ ('-' | '+'))) => {
                self.pos += 1 + usize::from(colon);
                let word = self.word(Some('}'))?;
                let val = self.get(&name);
                let nonempty = val.as_deref().is_some_and(|v| !v.is_empty());
                let present = if colon { nonempty } else { val.is_some() };
                Ok(match (op, present) {
                    ('-', true) | ('+', false) => val.unwrap_or_default(),
                    _ => word,
                })
            }
            // Treat unknown operators as plain references, as in `interpolate`.
            // Skip to the matching brace without interpreting quotes.
            (Some(_), _) => {
                let mut depth = 1u32;
                while depth > 0 {
                    match self.next() {
                        Some('{') => depth += 1,
                        Some('}') => depth -= 1,
                        Some(_) => {}
                        None => bail!("missing '}}'"),
                    }
                }
                Ok(self.get(&name).unwrap_or_default())
            }
            (None, _) => bail!("missing '}}'"),
        }
    }

    fn name(&mut self) -> String {
        let mut name = String::new();
        while let Some(c) = self.peek().filter(|&c| is_name_char(c)) {
            name.push(c);
            self.pos += 1;
        }
        name
    }
}

/// Expand `instr` against `vars` using the Dockerfile's `escape` token for words.
/// The planner resolves `FROM` against global ARGs.
pub fn expand_instruction(instr: &Instruction, vars: &Vars, escape: char) -> Result<Instruction> {
    let e = |s: &str| interpolate(s, vars);
    let w = |s: &str| process_word(s, vars, escape);
    let pairs = |kvs: &[(String, String)]| -> Result<Vec<(String, String)>> {
        kvs.iter().map(|(k, v)| Ok((w(k)?, w(v)?))).collect()
    };
    Ok(match instr {
        Instruction::Run(r) => Instruction::Run(parser::Run {
            cmd: r.cmd.clone(), // left raw (see module docs)
            mounts: r.mounts.iter().map(|m| expand_mount(m, vars)).collect(),
            network: r.network.clone(),
            security: r.security.clone(),
            extra_flags: r.extra_flags.clone(),
            heredoc: r.heredoc.clone(),
        }),
        Instruction::Copy(c) => Instruction::Copy(parser::Copy {
            sources: c.sources.iter().map(|s| w(s)).collect::<Result<_>>()?,
            dest: w(&c.dest)?,
            json: c.json,
            from: c.from.as_deref().map(e),
            chown: c.chown.as_deref().map(e),
            chmod: c.chmod.as_deref().map(e),
            link: c.link,
            add: c.add.as_ref().map(|a| parser::Add {
                checksum: a.checksum.as_deref().map(e),
                ..a.clone()
            }),
            extra_flags: c.extra_flags.clone(),
        }),
        Instruction::Env(kvs) => Instruction::Env(pairs(kvs)?),
        Instruction::Workdir(d) => Instruction::Workdir(w(d)?),
        Instruction::User(u) => Instruction::User(w(u)?),
        Instruction::Arg { name, default } => Instruction::Arg {
            name: name.clone(),
            default: default.as_deref().map(w).transpose()?,
        },
        Instruction::Label(kvs) => Instruction::Label(pairs(kvs)?),
        Instruction::Entrypoint(c) => Instruction::Entrypoint(expand_cmd(c, vars)),
        Instruction::Cmd(c) => Instruction::Cmd(expand_cmd(c, vars)),
        // SHELL takes no substitution in Docker: `$SH` names an executable called `$SH`.
        Instruction::Other { name, .. } if name == "SHELL" => instr.clone(),
        // Process the list as one word to preserve spacing and the cache key.
        // BuildKit splits at whitespace first, so EXPOSE "80 81" leaves unmatched quotes.
        Instruction::Other { name, args } if name == "EXPOSE" => Instruction::Other {
            name: name.clone(),
            args: w(args)?,
        },
        Instruction::Other { name, args } => Instruction::Other {
            name: name.clone(),
            args: e(args),
        },
        Instruction::From(_) => instr.clone(),
    })
}

fn expand_cmd(cmd: &Cmdline, vars: &Vars) -> Cmdline {
    match cmd {
        Cmdline::Shell(s) => Cmdline::Shell(interpolate(s, vars)),
        Cmdline::Exec(v) => Cmdline::Exec(v.iter().map(|a| interpolate(a, vars)).collect()),
    }
}

fn expand_mount(m: &parser::Mount, vars: &Vars) -> parser::Mount {
    parser::Mount {
        typ: m.typ.clone(),
        from: m.from.as_deref().map(|s| interpolate(s, vars)),
        source: m.source.as_deref().map(|s| interpolate(s, vars)),
        target: m.target.as_deref().map(|s| interpolate(s, vars)),
        readonly: m.readonly,
        rw: m.rw,
        uid: m.uid.as_deref().map(|s| interpolate(s, vars)),
        gid: m.gid.as_deref().map(|s| interpolate(s, vars)),
        mode: m.mode.as_deref().map(|s| interpolate(s, vars)),
        size: m.size.as_deref().map(|s| interpolate(s, vars)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vars {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn simple_and_braced() {
        let v = vars(&[("FOO", "bar"), ("N", "3")]);
        assert_eq!(interpolate("$FOO/x", &v), "bar/x");
        assert_eq!(interpolate("${FOO}baz", &v), "barbaz");
        assert_eq!(interpolate("v$N.$MISSING.end", &v), "v3..end");
        assert_eq!(interpolate(r"a\$FOO", &v), "a$FOO"); // escaped
    }

    #[test]
    fn modifiers() {
        let v = vars(&[("SET", "x"), ("EMPTY", "")]);
        assert_eq!(interpolate("${SET:-d}", &v), "x");
        assert_eq!(interpolate("${EMPTY:-d}", &v), "d"); // empty -> default with :-
        assert_eq!(interpolate("${EMPTY-d}", &v), ""); // empty is "set" for -
        assert_eq!(interpolate("${MISSING:-d}", &v), "d");
        assert_eq!(interpolate("${SET:+yes}", &v), "yes");
        assert_eq!(interpolate("${MISSING:+yes}", &v), "");
        assert_eq!(interpolate("${MISSING:-${SET}}", &v), "x"); // word interpolated
    }

    /// Cases ported from buildkit's shell lexer tests
    /// (moby/buildkit `frontend/dockerfile/shell/lex_test.go`), restricted to plain
    /// variable substitution — the part that applies to Dockerfile interpolation. The
    /// quote/word-splitting and pattern-op (`${v/a/b}`, `${#v}`, `${v##p}`) behaviours
    /// there are out of scope: a RUN's shell form is parsed by the guest shell, not here.
    #[test]
    fn buildkit_lex_cases() {
        let v = vars(&[("FOO", "bar"), ("BAR", "baz"), ("EMPTY", "")]);
        let cases: &[(&str, &str)] = &[
            ("$FOO", "bar"),
            ("${FOO}", "bar"),
            ("${FOO}x", "barx"),
            ("$FOO/x", "bar/x"),
            ("$NOPE", ""),
            ("${NOPE}", ""),
            (r"\$FOO", "$FOO"),
            ("$", "$"),
            ("foo$", "foo$"),
            ("${FOO:-def}", "bar"),
            ("${EMPTY:-def}", "def"),
            ("${NOPE:-def}", "def"),
            ("${EMPTY-def}", ""),
            ("${NOPE-def}", "def"),
            ("${FOO:+set}", "set"),
            ("${EMPTY:+set}", ""),
            ("${NOPE:+set}", ""),
            ("${FOO+set}", "set"),
            ("${EMPTY+set}", "set"),
            ("${NOPE+set}", ""),
            ("${FOO:-${BAR}}", "bar"),
            ("${NOPE:-${BAR}}", "baz"),
            ("a $FOO b ${BAR} c", "a bar b baz c"),
        ];
        for (input, want) in cases {
            assert_eq!(&interpolate(input, &v), want, "input {input:?}");
        }
    }

    #[test]
    fn a_word_that_does_not_lex_is_named_without_credentials() {
        let err = process_word("https://u:it's-pw@h/f /x", &Vars::new(), '\\').unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains("unterminated") && !err.contains("pw"), "{err}");
        let err = process_word("'plain", &Vars::new(), '\\').unwrap_err();
        assert!(format!("{err:#}").starts_with("'plain: "), "{err:#}");
    }

    #[test]
    fn process_word_removes_quotes_and_escapes() {
        let v = vars(&[("FOO", "bar"), ("EMPTY", "")]);
        let cases: &[(&str, &str)] = &[
            (r#""a \"b\"""#, r#"a "b""#),
            (r#""a\\b""#, r"a\b"),
            (r#""a\b""#, r"a\b"),
            (r"a\\b", r"a\b"),
            (r"C:\path", "C:path"),
            (r"a\ b", "a b"),
            ("abc\\", "abc"),
            (r"\$FOO", "$FOO"),
            (r#""\$FOO""#, "$FOO"),
            ("'$FOO'", "$FOO"),
            (r#"'a\"b'"#, r#"a\"b"#),
            (r#""$FOO""#, "bar"),
            ("$FOO", "bar"),
            (r#"a'b c'"d $FOO"\ e"#, "ab cd bar e"),
            (r#""""#, ""),
            ("y  z", "y  z"),
            (r#""it's""#, "it's"),
            (r#"${NOPE:-"a b"}"#, "a b"),
            (r#""${NOPE:-x y}""#, "x y"),
            (r"${NOPE:-a\}b}", "a}b"),
            ("${EMPTY-d}", ""),
            ("${FOO:+'$x'}", "$x"),
            ("${FOO#x}", "bar"),
            ("$", "$"),
            ("$1", "$1"),
        ];
        for (input, want) in cases {
            assert_eq!(process_word(input, &v, '\\').unwrap(), *want, "{input}");
        }
        for bad in [r#""abc"#, r#""abc\"#, "'abc", "${FOO", "${NOPE:-x"] {
            assert!(process_word(bad, &v, '\\').is_err(), "{bad}");
        }
        // With a backtick escape a backslash is an ordinary character.
        let tick: &[(&str, &str)] = &[
            (r#""a `"b`"""#, r#"a "b""#),
            (r"C:\tools", r"C:\tools"),
            (r#""C:\tools""#, r"C:\tools"),
            ("``", "`"),
            ("`$FOO", "$FOO"),
            ("\"`x\"", "`x"),
        ];
        for (input, want) in tick {
            assert_eq!(process_word(input, &v, '`').unwrap(), *want, "{input}");
        }
        assert_eq!(
            literal_word("'$FOO'", '\\').unwrap().as_deref(),
            Some("$FOO")
        );
        assert_eq!(literal_word("a$FOO", '\\').unwrap(), None);
    }

    #[test]
    fn instructions_take_their_words_as_docker_does() {
        let v = vars(&[("FOO", "bar")]);
        let expand = |src: &str| {
            let df = parser::parse(src).unwrap();
            let instr = df.instructions.last().unwrap();
            expand_instruction(instr, &v, df.escape).unwrap()
        };
        let env = |src: &str| match expand(src) {
            Instruction::Env(kvs) | Instruction::Label(kvs) => kvs,
            other => panic!("{other:?}"),
        };
        let pairs = |kvs: &[(&str, &str)]| -> Vec<(String, String)> {
            kvs.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let cases: &[(&str, &[(&str, &str)])] = &[
            (r#"ENV X="a \"b\"""#, &[("X", r#"a "b""#)]),
            (
                r#"ENV A="x y" B='$FOO' C=$FOO"#,
                &[("A", "x y"), ("B", "$FOO"), ("C", "bar")],
            ),
            (r#"ENV X y  "z w""#, &[("X", "y  z w")]),
            ("ENV X a=b", &[("X", "a=b")]),
            (
                r#"LABEL "com.example.k"="a b""#,
                &[("com.example.k", "a b")],
            ),
            (
                "# escape=`\nENV X=\"a `\"b`\"\" P=C:\\tools Q=``",
                &[("X", r#"a "b""#), ("P", r"C:\tools"), ("Q", "`")],
            ),
        ];
        for (src, want) in cases {
            assert_eq!(env(src), pairs(want), "{src}");
        }
        assert_eq!(
            expand(r#"WORKDIR "/a b""#),
            Instruction::Workdir("/a b".into())
        );
        assert_eq!(expand(r#"USER "$FOO""#), Instruction::User("bar".into()));
        match expand(r#"COPY "a b" 'c$d' /x/"#) {
            Instruction::Copy(c) => {
                assert_eq!(c.sources, ["a b", "c$d"]);
                assert_eq!(c.dest, "/x/");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            expand(r#"EXPOSE "80" 81/tcp"#),
            Instruction::Other {
                name: "EXPOSE".into(),
                args: "80 81/tcp".into()
            }
        );
    }

    #[test]
    fn expand_run_and_copy() {
        let v = vars(&[("UID", "1000"), ("D", "bookworm")]);
        // A RUN command is left raw for the guest shell (its --mount fields do expand).
        let run = Instruction::Run(parser::Run {
            cmd: Cmdline::Shell("useradd -u ${UID} dev".into()),
            mounts: vec![parser::Mount {
                typ: "bind".into(),
                from: None,
                source: Some("/src-$D".into()),
                target: Some("/t".into()),
                readonly: true,
                rw: false,
                uid: None,
                gid: None,
                mode: None,
                size: None,
            }],
            network: None,
            security: None,
            extra_flags: Vec::new(),
            heredoc: None,
        });
        match expand_instruction(&run, &v, '\\').unwrap() {
            Instruction::Run(r) => {
                assert_eq!(r.cmd, Cmdline::Shell("useradd -u ${UID} dev".into())); // raw
                assert_eq!(r.mounts[0].source.as_deref(), Some("/src-bookworm")); // mount expands
            }
            _ => panic!(),
        }
        let copy = Instruction::Copy(parser::Copy {
            sources: vec!["a-$D".into()],
            dest: "/x/$D/".into(),
            json: false,
            from: Some("stage-$D".into()),
            chown: Some("$UID:$UID".into()),
            chmod: None,
            link: true,
            add: None,
            extra_flags: Vec::new(),
        });
        match expand_instruction(&copy, &v, '\\').unwrap() {
            Instruction::Copy(c) => {
                assert_eq!(c.sources, vec!["a-bookworm".to_string()]);
                assert_eq!(c.dest, "/x/bookworm/");
                assert_eq!(c.from.as_deref(), Some("stage-bookworm"));
                assert_eq!(c.chown.as_deref(), Some("1000:1000"));
            }
            _ => panic!(),
        }
    }
}
