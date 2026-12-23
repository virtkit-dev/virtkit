//! `vk exec` in a Linux guest without vk-agent, through its qemu-ga ([`crate::qga`]).
//!
//! qemu-ga passes arguments verbatim to `/bin/sh` as root, which changes directory and executes
//! the command without reparsing them. Since `guest-exec` returns output only on exit, a
//! foreground command writes both streams to a pipe that [`FOLLOWED`] copies to segment files,
//! which vk reads as they grow. Passing variables through `guest-exec` keeps them out of files
//! and command lines visible to other users.

use std::io::Write;

use anyhow::{Result, bail};

use crate::qga::{AgentError, Client, ExecStatus, Lost};
use crate::winexec::{CHUNK, CONNECT_TIMEOUT, Progress, resuming, run_program};

/// Each command gets a directory of its own here, which only root enters. On a tmpfs.
const RUN_DIR: &str = "/run/vk-exec";

/// Where the scripts find their own commands (NixOS has them in the last one). The command's
/// `PATH` may lack them.
const TOOLS: &str = "/usr/bin:/bin:/run/current-system/sw/bin";

/// Run a background command with `sh -c BACKGROUND vk <TOOLS> <run dir> <command's dir> <cwd>
/// <argv…>`, its output going to `log` in the command's directory. An empty `cwd` keeps
/// qemu-ga's working directory. Set the usual umask (022) in case qemu-ga inherited its daemon's
/// mask.
const BACKGROUND: &str = r#"umask 022
(PATH=$1; mkdir -p -m 700 "$2" && mkdir -m 700 "$3") && exec >"$3/log" </dev/null 2>&1 || exit 125
[ -z "$4" ] || cd -P "$4" || exit 1
shift 4
exec "$@"
"#;

/// Run a foreground command with `sh -c FOLLOWED vk <TOOLS> <run dir> <command's dir> <end>
/// <cwd> <argv…>`. Its output goes to the files `0`, `1`… of the command's directory, followed
/// by `<end><end> <exit code>`. The shell that runs the command sets no variable, since the
/// command may have it in its environment.
///
/// Each segment holds up to 32 reads of 64 KiB, and the shell waits for vk to empty the older one
/// before it starts a third. Together they hold at most 4 MiB, less after short reads, then the
/// command blocks. `dd` writes each read at once, which uutils' does not when given a `conv=`.
///
/// The file `lost`, made while there is room, ends the output when a segment cannot be written:
/// its line has no exit code. Moving it into place needs no more room.
///
/// A process the command leaves behind keeps a pipe that takes its output: once vk has removed
/// the directory, `cat` drops it.
const FOLLOWED: &str = r#"umask 022
(PATH=$1; mkdir -p -m 700 "$2" && mkdir -m 700 "$3" && echo "$4$4 lost" >"$3/lost") || exit 125
{
	(
		[ -z "$5" ] || cd -P "$5" || exit 1
		shift 5
		exec "$@"
	) </dev/null 2>&1
	echo "$4$4 $?"
} | {
	PATH=$1
	n=0
	while :; do
		said=$(LC_ALL=C dd bs=65536 count=32 2>&1 >>"$3/$n") || {
			[ -d "$3" ] || exec cat >/dev/null
			echo "$said" >&2
			[ ! -e "$3/$n" ] || n=$((n + 1))
			mv "$3/lost" "$3/$n"
			exit 125
		}
		reads=${said%% records in*}
		[ $((${reads##*[!0-9+]})) -eq 32 ] || exit 0
		while [ $n -gt 0 ] && [ -s "$3/$((n - 1))" ]; do
			sleep 0.1 || sleep 1
		done
		rm -f "$3/$((n - 1))"
		n=$((n + 1))
	done
}
"#;

/// Remove a command's files with `sh -c CLEAN_UP vk <TOOLS> <run dir> <command's dir>`. If the
/// command has yet to make its directory, take the name with a regular file to prevent launch.
/// Otherwise, rename the directory to prevent new segments, then truncate and remove its files:
/// a surviving `dd` may still have the last one open. Running this again does not bring the
/// directory back.
const CLEAN_UP: &str = r#"PATH=$1
mkdir -p -m 700 "$2"
(set -C; : >"$3") 2>/dev/null && exit
[ -d "$3" ] || exit 0
mv "$3" "$3.old" || exit
for file in "$3.old"/*; do
	[ ! -f "$file" ] || true >"$file"
done
rm -rf "$3.old"
"#;

/// Variables that change how bash, as `/bin/sh`, runs the scripts themselves.
const SHELL_VARS: [&str; 2] = ["SHELLOPTS", "BASHOPTS"];

/// A command that wrote this much since the last look is read again at once.
const BUSY: u64 = 64 * 1024;

/// Start with container defaults before applying `ENV` and `--env`.
/// `guest-exec` supplies no other variables.
const BASE_ENV: [(&str, &str); 2] = [
    (
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ),
    ("HOME", "/root"),
];

/// `--env` entries as pairs.
pub fn parse_env(env: &[String]) -> Result<Vec<(String, String)>> {
    env.iter()
        .map(|entry| match entry.split_once('=') {
            Some((key, value)) if !key.is_empty() => Ok((key.to_string(), value.to_string())),
            _ => bail!("invalid --env {entry:?} (expected KEY=value)"),
        })
        .collect()
}

/// Refuse the variables `/bin/sh` may drop before it executes the command, and those it obeys.
pub fn check_env(env: &[(String, String)]) -> Result<()> {
    for (key, _) in env {
        if !vk_core::runcfg::is_env_name(key) {
            bail!("--env {key}: not a shell variable name");
        }
        if SHELL_VARS.contains(&key.as_str()) {
            bail!("--env {key}: the guest's shell reads it before it runs the command");
        }
    }
    Ok(())
}

/// `dir` as `cd` takes it: a relative one that neither `CDPATH` nor `-` redirects.
fn cd_arg(dir: Option<&str>) -> String {
    match dir {
        None | Some("") => String::new(),
        Some(dir) if dir.starts_with('/') => dir.to_string(),
        Some(dir) => format!("./{dir}"),
    }
}

/// Overlay `env` on [`BASE_ENV`] as `KEY=value` entries. The last value for each name wins.
pub fn environment(env: &[(String, String)]) -> Vec<String> {
    let mut vars: Vec<(&str, &str)> = BASE_ENV.to_vec();
    for (key, value) in env {
        vars.retain(|(name, _)| name != key);
        vars.push((key, value));
    }
    vars.iter().map(|(k, v)| format!("{k}={v}")).collect()
}

/// Run `argv` as root through `ga` with `env` in `dir`. Stream output to `out` and return the
/// exit code or 128 plus the signal number. For a background command, print the guest log
/// path to stderr and return 0 as soon as the command starts. An interrupted vk leaves the
/// command running, until it has filled its segments ([`FOLLOWED`]).
pub fn exec(
    ga: &mut Client,
    argv: &[String],
    env: &[(String, String)],
    dir: Option<&str>,
    background: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    exec_under(ga, RUN_DIR, argv, env, dir, background, out)
}

/// [`TOOLS`], or in tests, whose agents run on the host, wherever the host has them.
fn tools() -> String {
    match std::env::var("PATH") {
        Ok(path) if cfg!(test) => path,
        _ => TOOLS.to_string(),
    }
}

/// [`exec`] with its files under `run_dir`.
fn exec_under(
    ga: &mut Client,
    run_dir: &str,
    argv: &[String],
    env: &[(String, String)],
    dir: Option<&str>,
    background: bool,
    out: &mut dyn Write,
) -> Result<i32> {
    match argv.first() {
        None => bail!("no command to run"),
        Some(command) if command.starts_with('-') => {
            bail!("{command}: the guest's shell may take it for an option (try ./{command})")
        }
        Some(_) => {}
    }
    let nonce = vk_host::scratch::random_nonce;
    let files = format!("{run_dir}/{}", nonce()?);
    let (end, cwd) = (nonce()?, cd_arg(dir));
    let args = |head: &[&str]| -> Vec<String> {
        let head = head.iter().map(|arg| arg.to_string());
        head.chain(argv.iter().cloned()).collect()
    };
    let env = environment(env);
    let tools = &tools();
    if background {
        let args = args(&["-c", BACKGROUND, "vk", tools, run_dir, &files, &cwd]);
        ga.exec_env("/bin/sh", &args, &env, false)?;
        eprintln!(
            "virtkit: started in the background; its output goes to {files}/log in the guest"
        );
        return Ok(0);
    }
    let args = args(&["-c", FOLLOWED, "vk", tools, run_dir, &files, &end, &cwd]);
    // Captured for what `sh` says when it cannot run the command or keep its output.
    let pid = match ga.exec_env("/bin/sh", &args, &env, true) {
        Ok(pid) => pid,
        Err(e) => {
            // The command may have started despite the lost answer.
            if e.is::<Lost>() {
                clean_up(ga, tools, run_dir, &files);
            }
            return Err(e);
        }
    };
    let mut output = Output {
        // Twice, so that a command line that shows the shell's arguments does not hold it.
        end: format!("{end}{end} ").into_bytes(),
        held: Vec::new(),
        code: None,
        out,
    };
    let mut progress = Progress::default();
    let ran = resuming(ga, &mut progress, |ga, progress| {
        follow(ga, pid, &files, progress, &mut output)
    });
    clean_up(ga, tools, run_dir, &files);
    if progress.exited.is_none() {
        // qemu-ga keeps an exited process until asked about it.
        let _ = ga.exec_status(pid);
    }
    ran
}

/// Prevent launch, or remove the command's files to unblock writers. Best effort: leftovers go
/// with the guest's next boot.
fn clean_up(ga: &mut Client, tools: &str, run_dir: &str, files: &str) {
    let args = ["-c", CLEAN_UP, "vk", tools, run_dir, files];
    if let Err(e) = run_program(ga, "/bin/sh", &args)
        && e.is::<Lost>()
        && ga.reconnect(CONNECT_TIMEOUT).is_ok()
    {
        let _ = run_program(ga, "/bin/sh", &args);
    }
}

/// Open the segment `n` of `files`, `None` when it is not there yet. Any other failure is an
/// error: waiting for the segment would block the command.
fn open_segment(ga: &mut Client, files: &str, n: u64) -> Result<Option<i64>> {
    let absent = |e: &AgentError| e.desc.contains("No such file or directory");
    match ga.file_open(&format!("{files}/{n}"), "rb") {
        Ok(handle) => Ok(Some(handle)),
        Err(e) if e.downcast_ref().is_some_and(absent) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A followed command's output, on its way to `out`: what comes before the line that ends it.
struct Output<'a> {
    /// what the last line starts with, before the exit code
    end: Vec<u8>,
    /// bytes that may belong to that line
    held: Vec<u8>,
    /// the exit code, once the last line came. What follows is another process's.
    code: Option<i32>,
    out: &'a mut dyn Write,
}

impl Write for Output<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.code.is_some() {
            return Ok(bytes.len());
        }
        self.held.extend_from_slice(bytes);
        let end = &self.end;
        let found = self.held.windows(end.len()).position(|w| w == end);
        let output = found.unwrap_or_else(|| {
            let tail = self.held.len().min(end.len() - 1);
            let start = (self.held.len() - tail..self.held.len())
                .find(|&at| end.starts_with(&self.held[at..]));
            start.unwrap_or(self.held.len())
        });
        self.out.write_all(&self.held[..output])?;
        self.held.drain(..output);
        if found.is_some()
            && let Some(newline) = self.held.iter().position(|&b| b == b'\n')
        {
            let code = std::str::from_utf8(&self.held[self.end.len()..newline]);
            self.code = code.ok().and_then(|code| code.parse().ok());
            if self.code.is_none() {
                return Err(std::io::Error::other(
                    "the guest could not keep the command's output (is its /run full?)",
                ));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Copy the segments `pid` writes in the guest directory `files` to `output`, from where
/// `progress` is, emptying each once read. Return the command's exit code.
fn follow(
    ga: &mut Client,
    pid: i64,
    files: &str,
    progress: &mut Progress,
    output: &mut Output,
) -> Result<i32> {
    loop {
        // Status first: once it reads exited, the shell has written everything.
        if progress.exited.is_none() {
            let status = match ga.exec_status(pid) {
                // It exited, and qemu-ga forgot it with an answer that got lost.
                Err(e) if e.is::<AgentError>() => ExecStatus {
                    exited: true,
                    ..Default::default()
                },
                status => status?,
            };
            progress.exited = status.exited.then_some(status);
        }
        if progress.open.is_none() {
            if progress.segment > 0 && progress.offset == 0 {
                // Tells the shell it may complete another segment.
                let previous = format!("{files}/{}", progress.segment - 1);
                let handle = ga.file_open(&previous, "w")?;
                ga.file_close(handle)?;
            }
            progress.open = open_segment(ga, files, progress.segment)?;
            if let Some(handle) = progress.open
                && progress.offset > 0
            {
                ga.file_seek(handle, progress.offset)?;
            }
        }
        if let Some(handle) = progress.open {
            // Looked for before the last read: a segment is complete once the next one exists.
            let next = open_segment(ga, files, progress.segment + 1)?;
            if let Some(next) = next {
                ga.file_close(next)?;
            }
            let start = progress.offset;
            loop {
                let (bytes, eof) = ga.file_read(handle, CHUNK)?;
                output.write_all(&bytes)?;
                progress.offset += bytes.len() as u64;
                if eof || bytes.is_empty() || output.code.is_some() {
                    break;
                }
            }
            output.flush()?;
            if let Some(code) = output.code {
                progress.open = None;
                let _ = ga.file_close(handle);
                return Ok(code);
            }
            if next.is_some() {
                progress.open = None;
                ga.file_close(handle)?;
                progress.segment += 1;
                progress.offset = 0;
                continue;
            }
            if progress.offset - start >= BUSY {
                continue;
            }
        }
        match &progress.exited {
            None => std::thread::sleep(crate::winexec::POLL),
            Some(status) if progress.segment + progress.offset == 0 && progress.open.is_none() => {
                bail!("the guest did not start the command: {}", stderr_of(status))
            }
            Some(status) => bail!(
                "the guest lost the end of the command's output: {}",
                stderr_of(status)
            ),
        }
    }
}

/// What a command wrote to the stderr `guest-exec` captured.
fn stderr_of(status: &ExecStatus) -> String {
    let stderr = status
        .err_data
        .as_deref()
        .and_then(crate::sshagent::b64_decode)
        .unwrap_or_default();
    match String::from_utf8_lossy(&stderr).trim() {
        "" => "it said nothing".to_string(),
        said => said.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Seek};

    use serde_json::{Value, json};

    use super::*;
    use crate::qga::testutil::{HANG_UP, TempDir, agent_socket, real_agent, synced};

    fn argv(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn a_command_gets_a_containers_environment_under_its_own() {
        let env = |vars: &[(&str, &str)]| {
            let vars: Vec<_> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            environment(&vars)
        };
        let path = format!("PATH={}", BASE_ENV[0].1);
        assert_eq!(env(&[]), [path.as_str(), "HOME=/root"]);
        assert_eq!(
            env(&[("HOME", "/srv"), ("A", "1"), ("A", "two \"words\"\n")]),
            [path.as_str(), "HOME=/srv", "A=two \"words\"\n"]
        );
    }

    #[test]
    fn env_entries_need_a_key_alone() {
        assert_eq!(
            parse_env(&argv(&["A=b=\"c\"\n", "B="])).unwrap(),
            [
                ("A".to_string(), "b=\"c\"\n".to_string()),
                ("B".to_string(), String::new())
            ]
        );
        assert!(parse_env(&argv(&["A"])).is_err());
        assert!(parse_env(&argv(&["=b"])).is_err());
    }

    #[test]
    fn env_names_are_the_shells() {
        let env = |key: &str| [(key.to_string(), "1".to_string())];
        assert!(check_env(&env("A_1")).is_ok());
        for refused in ["X.Y", "SHELLOPTS"] {
            let err = check_env(&env(refused)).unwrap_err().to_string();
            assert!(err.contains(refused), "{err}");
        }
    }

    #[test]
    fn a_command_is_not_the_shells_option() {
        let mut ga = crate::qga::testutil::client(synced);
        let err = exec(
            &mut ga,
            &argv(&["-c", "x"]),
            &[],
            None,
            false,
            &mut Vec::new(),
        );
        assert!(err.unwrap_err().to_string().contains("./-c"));
    }

    #[test]
    fn output_ends_at_its_last_line_however_it_is_cut() {
        let sent = b"a\nmark mar\0markmark 12\nanother's";
        for cut in 1..sent.len() {
            let mut out = Vec::new();
            let mut output = Output {
                end: b"markmark ".to_vec(),
                held: Vec::new(),
                code: None,
                out: &mut out,
            };
            for bytes in sent.chunks(cut) {
                output.write_all(bytes).unwrap();
            }
            assert_eq!(output.code, Some(12));
            assert_eq!(out, b"a\nmark mar\0");
        }
    }

    /// Run `args` in `dir` through the agent, their files under `run_dir`, as one string.
    fn run(
        ga: &mut Client,
        run_dir: &std::path::Path,
        args: &[&str],
        env: &[(&str, &str)],
        dir: Option<&str>,
    ) -> Result<(i32, String)> {
        let path = tools();
        let env: Vec<_> = [("PATH", path.as_str())]
            .iter()
            .chain(env)
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let mut out = Vec::new();
        let run_dir = run_dir.to_str().unwrap();
        let code = exec_under(ga, run_dir, &argv(args), &env, dir, false, &mut out)?;
        Ok((code, String::from_utf8(out).unwrap()))
    }

    /// Run commands through the agent `ga` stands for.
    fn runs_argument_vectors(ga: &mut Client, run_dir: &std::path::Path) {
        let mut run = |args: &[&str], env: &[(&str, &str)], dir: Option<&str>| {
            run(ga, run_dir, args, env, dir).unwrap()
        };
        // Arguments arrive as given, with both streams in order.
        assert_eq!(
            run(
                &["printf", "%s|", "a b", "$HOME", "\"q\"\n", "%"],
                &[],
                None
            ),
            (0, "a b|$HOME|\"q\"\n|%|".to_string())
        );
        assert_eq!(
            run(
                &[
                    "/bin/sh",
                    "-c",
                    "echo $V $n; echo err >&2; pwd; umask; exit 7"
                ],
                &[("V", "v 1"), ("n", "2")],
                Some("/dev")
            ),
            (7, "v 1 2\nerr\n/dev\n0022\n".to_string())
        );
        assert_eq!(run(&["/bin/sh", "-c", "kill -9 $$"], &[], None).0, 137);
        let path = [("PATH", "/nonexistent")];
        assert_eq!(run(&["/bin/sh", "-c", "exit 5"], &path, None).0, 5);
        assert_eq!(run(&["/nonexistent/program"], &[], None).0, 127);
        assert_eq!(run(&["true"], &[], Some("/nonexistent")).0, 1);
        assert_eq!(run(&["true"], &[], Some("/nonexistent/..")).0, 1);
        // A relative directory is not looked up in the command's `CDPATH`.
        let parent = run_dir.parent().unwrap();
        std::fs::create_dir_all(parent.join("elsewhere")).unwrap();
        let path = [("CDPATH", parent.to_str().unwrap())];
        assert_eq!(run(&["true"], &path, Some("elsewhere")).0, 1);
        // Longer than two segments.
        let (code, out) = run(&["seq", "1", "700000"], &[], None);
        assert_eq!((code, out.lines().count()), (0, 700_000));
        assert!(out.ends_with("\n700000\n"));
        // The command's exit ends the output, whatever it leaves behind.
        let stay = parent.join("stay");
        std::fs::write(&stay, "").unwrap();
        let script = "(while [ -e $STAY ]; do sleep 0.1; done; echo late) & echo done";
        let left = run(
            &["/bin/sh", "-c", script],
            &[("STAY", stay.to_str().unwrap())],
            None,
        );
        assert_eq!(left, (0, "done\n".to_string()));
        std::fs::remove_file(stay).unwrap();
        assert_eq!(std::fs::read_dir(run_dir).unwrap().count(), 0);
    }

    /// Runs only where the host has a qemu-ga.
    #[test]
    fn a_real_qemu_ga_runs_an_argument_vector() {
        let tmp = TempDir::new("shexec");
        let Some(agent) = real_agent(&tmp.0) else {
            eprintln!("skipped: no qemu-ga to run");
            return;
        };
        let mut ga = Client::connect(&agent.socket, crate::qga::DEFAULT_TIMEOUT).unwrap();
        runs_argument_vectors(&mut ga, &tmp.0.join("run"));
    }

    /// What [`host_agent`] has open and running.
    #[derive(Default)]
    struct Host {
        files: std::collections::HashMap<i64, std::fs::File>,
        children: std::collections::HashMap<i64, std::process::Child>,
        handles: i64,
        /// the most bytes seen in the run directory
        held: u64,
    }

    impl Host {
        /// What qemu-ga returns for `request`, `None` for an error.
        fn answer(&mut self, request: &Value, run_dir: &std::path::Path) -> Option<Value> {
            let arg = |name: &str| &request["arguments"][name];
            let strings = |name: &str| -> Vec<String> {
                serde_json::from_value(arg(name).clone()).unwrap_or_default()
            };
            Some(match request["execute"].as_str()? {
                "guest-exec" => {
                    let env = strings("env");
                    let child = std::process::Command::new(arg("path").as_str()?)
                        .args(strings("arg"))
                        .env_clear()
                        .envs(env.iter().filter_map(|entry| entry.split_once('=')))
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .spawn()
                        .ok()?;
                    let pid = i64::from(child.id());
                    self.children.insert(pid, child);
                    json!({ "pid": pid })
                }
                "guest-exec-status" => {
                    let pid = arg("pid").as_i64()?;
                    let status = self.children.get_mut(&pid)?.try_wait().unwrap();
                    match status {
                        None => json!({ "exited": false }),
                        Some(status) => {
                            self.children.remove(&pid);
                            json!({ "exited": true, "exitcode": status.code() })
                        }
                    }
                }
                "guest-file-open" => {
                    let write = arg("mode") == "w";
                    let file = std::fs::OpenOptions::new()
                        .read(!write)
                        .write(write)
                        .create(write)
                        .truncate(write)
                        .open(arg("path").as_str()?)
                        .ok()?;
                    self.handles += 1;
                    self.files.insert(self.handles, file);
                    json!(self.handles)
                }
                "guest-file-seek" => {
                    let offset = std::io::SeekFrom::Start(arg("offset").as_u64()?);
                    let file = self.files.get_mut(&arg("handle").as_i64()?)?;
                    json!({ "position": file.seek(offset).ok()?, "eof": false })
                }
                "guest-file-read" => {
                    let held = std::fs::read_dir(run_dir).into_iter().flatten().flatten();
                    let held = held.flat_map(|dir| std::fs::read_dir(dir.path()));
                    let held = held.flatten().flatten().flat_map(|file| file.metadata());
                    self.held = self.held.max(held.map(|meta| meta.len()).sum());
                    let count = arg("count").as_u64()?;
                    let file = self.files.get_mut(&arg("handle").as_i64()?)?;
                    let mut bytes = Vec::new();
                    file.take(count).read_to_end(&mut bytes).ok()?;
                    json!({
                        "count": bytes.len(),
                        "buf-b64": crate::sshagent::b64_encode(&bytes),
                        "eof": (bytes.len() as u64) < count,
                    })
                }
                "guest-file-close" => {
                    self.files.remove(&arg("handle").as_i64()?)?;
                    json!({})
                }
                _ => return None,
            })
        }
    }

    /// The agent's state and whether it lost an answer.
    type HostState = std::sync::Arc<std::sync::Mutex<(Host, bool)>>;

    /// An agent at `socket` that runs commands on the host, but hangs up instead of giving the
    /// answer `lose` picks, once.
    fn host_agent(
        socket: &std::path::Path,
        run_dir: &std::path::Path,
        lose: impl Fn(&Value, &Value) -> bool + Send + Sync + 'static,
    ) -> HostState {
        let state = std::sync::Arc::new(std::sync::Mutex::new((Host::default(), false)));
        let (host, run_dir) = (state.clone(), run_dir.to_path_buf());
        agent_socket(socket, move |request| {
            if request["execute"] == "guest-sync-delimited" {
                return synced(request);
            }
            let (host, lost) = &mut *host.lock().unwrap();
            let Some(answer) = host.answer(request, &run_dir) else {
                return b"{\"error\": {\"class\": \"GenericError\", \"desc\": \"No such file or directory\"}}\n".to_vec();
            };
            if !*lost && lose(request, &answer) {
                *lost = true;
                return HANG_UP.to_vec();
            }
            format!("{}\n", json!({ "return": answer })).into_bytes()
        });
        state
    }

    #[test]
    fn an_argument_vector_runs_in_the_shell() {
        let tmp = TempDir::new("shexec-host");
        let (socket, run_dir) = (tmp.0.join("ga.sock"), tmp.0.join("run"));
        let state = host_agent(&socket, &run_dir, |_, _| false);
        let mut ga = Client::connect(&socket, crate::qga::DEFAULT_TIMEOUT).unwrap();
        runs_argument_vectors(&mut ga, &run_dir);
        let (host, _) = &*state.lock().unwrap();
        assert!(host.files.is_empty());
        assert!((1..=4 << 20).contains(&host.held), "{}", host.held);
    }

    /// The agent acts on a request whose answer is lost.
    #[test]
    fn output_survives_a_lost_answer() {
        type Lose = fn(&Value, &Value) -> bool;
        let cases: [(&str, Lose); 5] = [
            ("read", |request, answer| {
                request["execute"] == "guest-file-read" && answer["count"] != 0
            }),
            ("emptied", |request, _| request["arguments"]["mode"] == "w"),
            ("next", |request, _| {
                let path = request["arguments"]["path"].as_str();
                path.is_some_and(|path| path.ends_with("/1"))
            }),
            ("closed", |request, _| {
                request["execute"] == "guest-file-close"
            }),
            ("exited", |request, answer| {
                request["execute"] == "guest-exec-status" && answer["exited"] == true
            }),
        ];
        std::thread::scope(|scope| {
            for (name, lose) in cases {
                scope.spawn(move || {
                    let tmp = TempDir::new(&format!("shexec-lost-{name}"));
                    let (socket, run_dir) = (tmp.0.join("ga.sock"), tmp.0.join("run"));
                    let state = host_agent(&socket, &run_dir, lose);
                    let mut ga = Client::connect(&socket, crate::qga::DEFAULT_TIMEOUT).unwrap();
                    let script = "seq 1 500000; exit 3";
                    let (code, out) =
                        run(&mut ga, &run_dir, &["/bin/sh", "-c", script], &[], None).unwrap();
                    assert!(state.lock().unwrap().1, "{name}: no answer was lost");
                    let want: String = (1..=500_000).map(|n| format!("{n}\n")).collect();
                    assert_eq!(code, 3, "{name}");
                    assert!(out == want, "{name}: {} of {}", out.len(), want.len());
                });
            }
        });
    }

    /// An agent with files in `tmp`, that loses the answers `lose` picks.
    fn started(
        tmp: &TempDir,
        lose: fn(&Value, &Value) -> bool,
    ) -> (Client, std::path::PathBuf, HostState) {
        let (socket, run_dir) = (tmp.0.join("ga.sock"), tmp.0.join("run"));
        let state = host_agent(&socket, &run_dir, lose);
        let ga = Client::connect(&socket, crate::qga::DEFAULT_TIMEOUT).unwrap();
        (ga, run_dir, state)
    }

    #[test]
    fn a_segment_the_guest_cannot_write_is_an_error_before_the_command_ends() {
        let tmp = TempDir::new("shexec-full");
        let (mut ga, run_dir, _) = started(&tmp, |_, _| false);
        let stay = tmp.0.join("stay");
        std::fs::write(&stay, "").unwrap();
        // The second segment cannot be created. The command then waits, writing nothing.
        let script = "for files in $RUN/*; do ln -s /nonexistent/1 $files/1; done
            seq 1 700000; n=0
            while [ -e $STAY ] && [ $n -lt 600 ]; do sleep 0.1; n=$((n + 1)); done";
        let env = [
            ("RUN", run_dir.to_str().unwrap()),
            ("STAY", stay.to_str().unwrap()),
        ];
        let err = run(&mut ga, &run_dir, &["/bin/sh", "-c", script], &env, None).unwrap_err();
        assert!(format!("{err:#}").contains("could not keep"), "{err:#}");
    }

    #[test]
    fn a_command_whose_start_is_not_confirmed_is_not_blocked() {
        fn starts(request: &Value, _: &Value) -> bool {
            request["execute"] == "guest-exec" && request["arguments"]["env"].is_array()
        }
        let tmp = TempDir::new("shexec-start");
        // Most likely before the shell made its directory, then after the command started.
        let late = |request: &Value, answer: &Value| {
            let lose = starts(request, answer);
            if lose {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            lose
        };
        for (name, lose) in [
            ("early", starts as fn(&Value, &Value) -> bool),
            ("late", late),
        ] {
            let tmp = TempDir(tmp.0.join(name));
            std::fs::create_dir(&tmp.0).unwrap();
            let (mut ga, run_dir, state) = started(&tmp, lose);
            let ran = run(&mut ga, &run_dir, &["seq", "1", "700000"], &[], None);
            assert!(ran.unwrap_err().is::<Lost>());
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            let ended = || {
                let (host, _) = &mut *state.lock().unwrap();
                let mut children = host.children.values_mut();
                children.all(|child| child.try_wait().unwrap().is_some())
            };
            while !ended() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{name}: the command is stuck"
                );
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }

    #[test]
    fn cleaning_up_twice_blocks_nothing_and_lets_nothing_start() {
        let tmp = TempDir::new("shexec-twice");
        let (mut ga, run_dir, state) = started(&tmp, |_, _| false);
        let (tools, dir) = (&tools(), run_dir.to_str().unwrap());
        let files = |name: &str| format!("{dir}/{name}");
        let start = |ga: &mut Client, files: &str| {
            let command = ["-c", FOLLOWED, "vk", tools, dir, files, "end", ""];
            let args = [&command[..], &["seq", "1", "3000000"]].concat();
            ga.exec_env("/bin/sh", &argv(&args), &[format!("PATH={tools}")], true)
                .unwrap()
        };

        // Started, and writing.
        let started = files("started");
        start(&mut ga, &started);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !std::path::Path::new(&started).join("1").exists() {
            assert!(std::time::Instant::now() < deadline, "no output");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        clean_up(&mut ga, tools, dir, &started);
        clean_up(&mut ga, tools, dir, &started);
        assert!(!std::path::Path::new(&started).is_dir());

        // Not started yet.
        let late = files("late");
        clean_up(&mut ga, tools, dir, &late);
        clean_up(&mut ga, tools, dir, &late);
        start(&mut ga, &late);

        loop {
            let ended = {
                let (host, _) = &mut *state.lock().unwrap();
                let mut children = host.children.values_mut();
                children.all(|child| child.try_wait().unwrap().is_some())
            };
            if ended {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "a command is stuck");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(std::path::Path::new(&late).is_file());
    }
}
