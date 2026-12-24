//! Warnings about the permission bits that a build hides in its context
//! ([`crate::run::CONTEXT_HIDDEN_MODE`]).

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::parser::{Copy, Instruction, is_url};
use super::plan::Plan;
use super::{Progress, Resolved, Sources, copy_src_files, instr_label, stage_label};

const OTHER_WRITE: u32 = 0o002;

/// Return one warning for each `COPY` or `ADD` without `--chmod` that copies world-writable files
/// or directories from a build context. The image gets them without the world-writable bit.
///
/// Files that are group-writable but not world-writable are not reported: under umask 002, every
/// file of a checkout is group-writable. Nothing is reported if the root of the context is
/// world-writable: the checkout was probably made under umask 000, which makes every file
/// world-writable. Bind mounts are not reported: vk cannot tell whether the `RUN` copies the
/// modes of the mounted files.
pub fn warnings(plan: &Plan, order: &[usize], resolved: &HashMap<usize, Resolved>) -> Vec<String> {
    let mut out = Vec::new();
    for &idx in order {
        let Some(stage) = resolved.get(&idx) else {
            continue;
        };
        for step in &stage.steps {
            let Instruction::Copy(c) = &step.instr else {
                continue;
            };
            if c.chmod.is_some() {
                continue;
            }
            let context = match &c.from {
                None => plan.stages[idx].context.as_path(),
                Some(from) if plan.stage_ref(from).is_some() => continue,
                Some(from) => match plan.named_context(from) {
                    Some(dir) => dir,
                    None => continue,
                },
            };
            let paths = world_writable(context, c);
            let Some(first) = paths.first() else {
                continue;
            };
            // Paths are quoted: a file name can hold a newline or a terminal escape sequence.
            let what = match paths.len() {
                1 => format!("{first:?} is world-writable"),
                n => format!("{n} files or directories are world-writable, including {first:?}"),
            };
            out.push(format!(
                "virtkit: warning: build: [{}] {}: in the build context {context:?}, {what}. The \
                 image does not get the group and other write bits. If it needs them, run chmod \
                 in a later RUN, or use --chmod, which gives the same mode to every file and \
                 directory copied. Otherwise, run chmod o-w in the context to stop this warning.",
                stage_label(plan, idx),
                instr_label(&step.instr),
            ));
        }
    }
    out
}

/// Print each distinct warning once: several compose services can use the same Dockerfile and
/// context.
pub fn print(progress: &Progress, warnings: impl IntoIterator<Item = String>) {
    let mut printed = HashSet::new();
    for line in warnings {
        if !printed.contains(&line) {
            progress.warn(&line);
            printed.insert(line);
        }
    }
}

/// The world-writable files and directories that `c` copies from `context`, as paths relative to
/// `context`. Empty if `context` itself is world-writable. Archives that `ADD` unpacks are left
/// out. Paths that cannot be read are skipped: the copy itself reports the error.
fn world_writable(context: &Path, c: &Copy) -> Vec<PathBuf> {
    if std::fs::metadata(context).is_ok_and(|m| m.permissions().mode() & OTHER_WRITE != 0) {
        return Vec::new();
    }
    let Ok(ign) = vk_core::dockerignore::Ignore::load(context) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for src in c.sources.iter().filter(|s| c.add.is_none() || !is_url(s)) {
        let Ok(refs) = copy_src_files(context, &ign, src, Sources::Patterns) else {
            continue;
        };
        // `ADD` unpacks an archive that a source names or matches. It does not unpack an archive
        // inside a directory that it copies.
        let named: HashSet<PathBuf> = match c.add {
            Some(_) => refs
                .matches
                .into_iter()
                .chain(vk_core::copyglob::resolve_source(context, src).ok())
                .collect(),
            None => HashSet::new(),
        };
        for path in &refs.entries {
            let writable = std::fs::symlink_metadata(path).is_ok_and(|m| {
                !m.file_type().is_symlink() && m.permissions().mode() & OTHER_WRITE != 0
            });
            if writable && !(named.contains(path) && super::add::unpacks(c, path)) {
                out.push(path.strip_prefix(context).unwrap_or(path).to_path_buf());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::super::exec::DryRun;
    use super::super::parser;
    use super::super::plan::PlanInput;
    use super::super::tests::tmpdir;
    use super::super::{BuildCache, Timings, Vars, drive, resolve_stages};
    use super::*;
    use std::sync::{Arc, Mutex};

    fn plan(dockerfile: &str, context: &Path) -> Plan {
        let input = PlanInput {
            dockerfile: parser::parse(dockerfile).unwrap(),
            origin: "Dockerfile".into(),
            context: context.to_path_buf(),
        };
        Plan::from_dockerfiles(&[input], &Vars::new()).unwrap()
    }

    fn chmod(path: impl AsRef<Path>, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The warnings of a build of `plan`.
    fn warned(plan: &Plan) -> Vec<String> {
        let order = plan.all_order().unwrap();
        let resolved =
            resolve_stages(plan, &order, &Vars::new(), &mut DryRun::new(), None).unwrap();
        warnings(plan, &order, &resolved)
    }

    #[test]
    fn only_world_writable_copies_without_chmod_are_reported() {
        let ctx = tmpdir("modes-warn");
        let chmod = |path: &str, mode| chmod(ctx.join(path), mode);
        std::fs::create_dir_all(ctx.join("data/spool")).unwrap();
        for file in ["data/spool/f", "data/plain", "group", "open"] {
            std::fs::write(ctx.join(file), b"x").unwrap();
        }
        std::os::unix::fs::symlink("plain", ctx.join("data/link")).unwrap();
        chmod("", 0o755);
        chmod("data", 0o755);
        chmod("data/spool", 0o1777);
        chmod("data/spool/f", 0o666);
        chmod("data/plain", 0o644);
        chmod("group", 0o664);
        chmod("open", 0o666);
        let warned = |steps: &str| warned(&plan(&format!("FROM scratch AS app\n{steps}\n"), &ctx));

        let dir = warned("COPY data /data");
        assert_eq!(dir.len(), 1, "{dir:?}");
        assert!(dir[0].contains("[app] COPY data -> /data"), "{dir:?}");
        assert!(
            dir[0].contains("2 files or directories are world-writable, including \"data/spool\"."),
            "{dir:?}"
        );
        let file = warned("ADD open /");
        assert!(file[0].contains("\"open\" is world-writable."), "{file:?}");

        assert!(warned("COPY group /").is_empty(), "group write alone");
        assert!(warned("COPY --chmod=666 open /").is_empty(), "--chmod");
        assert!(
            warned("RUN --mount=type=bind,source=open,target=/o true").is_empty(),
            "a bind mount"
        );
        chmod("", 0o777);
        assert!(warned("COPY data /data").is_empty(), "umask 000");
        let _ = std::fs::remove_dir_all(&ctx);
    }

    /// The files that `.dockerignore` excludes are not reported, unless a `!` pattern includes
    /// them again.
    #[test]
    fn dockerignore_applies_to_the_warnings() {
        let ctx = tmpdir("modes-ignore");
        chmod(&ctx, 0o755);
        for file in ["kept", "ignored", "again"] {
            std::fs::write(ctx.join(file), b"x").unwrap();
            chmod(ctx.join(file), 0o666);
        }
        std::fs::write(ctx.join(".dockerignore"), "ignored\nagain\n!again\n").unwrap();
        chmod(ctx.join(".dockerignore"), 0o644);
        let plan = plan("FROM scratch\nCOPY . /\n", &ctx);
        let Instruction::Copy(c) = &plan.stages[0].instructions[0] else {
            panic!("not a COPY");
        };
        assert_eq!(
            world_writable(&ctx, c),
            [Path::new("again"), Path::new("kept")]
        );
        let _ = std::fs::remove_dir_all(&ctx);
    }

    /// The warning names the context, because two compose services can hold the same instruction.
    /// The warning stays on one line whatever the file name.
    #[test]
    fn a_warning_names_its_context() {
        let base = tmpdir("modes-contexts");
        for dir in ["a", "b"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
            chmod(base.join(dir), 0o755);
            std::fs::write(base.join(dir).join("new\nline"), b"x").unwrap();
            chmod(base.join(dir).join("new\nline"), 0o666);
        }
        let of = |context: &str| {
            let lines = warned(&plan("FROM scratch\nCOPY . /\n", &base.join(context)));
            assert_eq!(lines.len(), 1, "{context}: {lines:?}");
            assert!(!lines[0].contains('\n'), "{lines:?}");
            assert!(
                lines[0].contains(&format!("{:?}", base.join(context))),
                "{lines:?}"
            );
            lines
        };
        assert_ne!(of("a"), of("b"));

        let mut named = plan("FROM scratch\nCOPY --from=extra . /\n", &base);
        named.named_contexts.insert("extra".into(), base.join("b"));
        let lines = warned(&named);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains(&format!("{:?}", base.join("b"))),
            "{lines:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_build_prints_its_warnings() {
        let ctx = tmpdir("modes-print");
        chmod(&ctx, 0o755);
        std::fs::write(ctx.join("open"), b"x").unwrap();
        chmod(ctx.join("open"), 0o666);
        let plan = plan("FROM scratch\nCOPY open /\n", &ctx);
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let progress = Progress::routed(Arc::new(move |line: &str| {
            sink.lock().unwrap().push(line.to_string())
        }));
        drive(
            &plan,
            &plan.all_order().unwrap(),
            &Vars::new(),
            &mut DryRun::new(),
            false,
            BuildCache::Instructions,
            &progress,
            &Arc::new(Timings::new()),
        )
        .unwrap();
        let count = |text: &str| {
            let lines = lines.lock().unwrap();
            lines.iter().filter(|l| l.contains(text)).count()
        };
        assert_eq!(count("\"open\" is world-writable."), 1);

        // Two services can give the same warning.
        print(&progress, ["line 1", "line 2", "line 1"].map(String::from));
        assert_eq!((count("line 1"), count("line 2")), (1, 1));
        let _ = std::fs::remove_dir_all(&ctx);
    }

    #[test]
    fn an_unpacked_archive_is_not_reported() {
        let ctx = tmpdir("modes-archive");
        let mut tar = tar::Builder::new(std::fs::File::create(ctx.join("a.tar")).unwrap());
        let mut header = tar::Header::new_gnu();
        header.set_size(1);
        header.set_mode(0o666);
        header.set_cksum();
        tar.append_data(&mut header, "f", &b"x"[..]).unwrap();
        tar.finish().unwrap();
        chmod(ctx.join("a.tar"), 0o666);
        chmod(&ctx, 0o755);
        let copy = |line: &str| match &plan(&format!("FROM scratch\n{line}\n"), &ctx).stages[0]
            .instructions[0]
        {
            Instruction::Copy(c) => world_writable(&ctx, c),
            other => panic!("{other:?}"),
        };
        std::fs::create_dir(ctx.join("d")).unwrap();
        std::fs::copy(ctx.join("a.tar"), ctx.join("d/b.tar")).unwrap();
        assert!(copy("ADD a.tar /").is_empty());
        assert!(copy("ADD *.tar /").is_empty());
        assert_eq!(copy("ADD d /"), [Path::new("d/b.tar")]);
        assert_eq!(copy("ADD --unpack=false a.tar /"), [Path::new("a.tar")]);
        assert_eq!(copy("COPY a.tar /"), [Path::new("a.tar")]);
        let _ = std::fs::remove_dir_all(&ctx);
    }
}
