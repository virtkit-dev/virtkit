//! `vk clean`: the host's VMs and its caches in one table, largest first, and a numbered
//! selection of what goes. Pure: the caller gathers the [`Item`]s and the [`Caches`] estimate,
//! reads the answers, and carries the [`Plan`] out through `vk delete`, `vk reset` and `vk gc`,
//! which check again, under their locks, everything this table was drawn from.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use crate::usage::fmt_compact;

/// A VM whose state `vk delete` would remove whole.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// the name `vk delete` and `vk reset` take
    pub name: String,
    pub dir: PathBuf,
    /// the state dir's `(dev, inode)` when it was listed: `vk delete` and `vk reset` refuse a
    /// dir made at its path since
    pub id: (u64, u64),
    /// as `vk list` shows it
    pub status: String,
    /// at rest: stopped or never booted, and not held by a run below. Anything else is
    /// listed without a number.
    pub at_rest: bool,
    /// allocated bytes under its state dir, its compose services' included
    pub disk_bytes: Option<u64>,
    /// what `vk reset` would free: a stopped dev environment's boot images, when it has any
    pub images: Option<u64>,
    /// seconds since a run last held its state dir
    pub idle_secs: Option<u64>,
    /// the dev workspace or the run's project directory
    pub workspace: Option<PathBuf>,
    /// the workspace is gone, and the directory that held it is still there
    pub workspace_gone: bool,
}

/// What a `vk gc --all-unused` pass would reclaim now: its categories, largest first.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Caches {
    pub parts: Vec<(&'static str, u64)>,
    /// the state dirs whose images its `dev images` and `run images` parts take, each with the
    /// bytes
    pub images: Vec<(PathBuf, u64)>,
}

impl Caches {
    pub fn total(&self) -> u64 {
        self.parts.iter().fold(0, |t, (_, b)| t.saturating_add(*b))
    }

    /// [`Self::total`], less the images it counts in `dirs`, which a deletion or a reset takes
    /// first.
    fn total_besides(&self, dirs: &[&Path]) -> u64 {
        let taken = (self.images.iter())
            .filter(|(d, _)| dirs.contains(&d.as_path()))
            .fold(0u64, |t, (_, b)| t.saturating_add(*b));
        self.total().saturating_sub(taken)
    }
}

/// What the answers selected, by index into the [`order`]ed items.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub delete: BTreeSet<usize>,
    pub reset: BTreeSet<usize>,
    pub caches: bool,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.delete.is_empty() && self.reset.is_empty() && !self.caches
    }
}

/// What one answer means.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// the selection so far, with this answer's added
    Selected(Plan),
    /// review the selection: an empty answer
    Review,
    /// leave without doing anything
    Quit,
}

/// Put the items in the order they are numbered: those at rest by size, largest first, then
/// the others, which take no number.
pub fn order(items: &mut [Item]) {
    items.sort_by(|a, b| {
        b.at_rest
            .cmp(&a.at_rest)
            .then(b.disk_bytes.cmp(&a.disk_bytes))
            .then(a.name.cmp(&b.name))
    });
}

/// How many of the [`order`]ed items are numbered: row `n` is `items[n - 1]`.
fn numbered(items: &[Item]) -> usize {
    items.iter().take_while(|i| i.at_rest).count()
}

/// List numbered rows first, then busy VMs. Show IMAGES only for a table with boot
/// images and abbreviate `$HOME` to `~` in workspaces. List nonempty caches below as `c`.
pub fn render(items: &[Item], caches: &Caches, home: Option<&Path>) -> String {
    let dash = || "-".to_string();
    let n = numbered(items);
    let show_images = items.iter().any(|i| i.images.is_some());
    let mut headers = vec!["#", "NAME", "STATUS", "ON_DISK"];
    if show_images {
        headers.push("IMAGES");
    }
    headers.extend(["LAST_USED", "WORKSPACE"]);
    let rows: Vec<Vec<String>> = items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let mut workspace = item
                .workspace
                .as_deref()
                .map_or_else(dash, |w| crate::vms::tilde(w, home));
            if item.workspace_gone {
                workspace.push_str(" (gone)");
            }
            let mut row = vec![
                match i < n {
                    true => (i + 1).to_string(),
                    false => String::new(),
                },
                item.name.clone(),
                item.status.clone(),
                crate::devlist::fmt_size(item.disk_bytes),
            ];
            if show_images {
                row.push(crate::devlist::fmt_size(item.images));
            }
            row.extend([
                item.idle_secs.map_or_else(dash, crate::vms::fmt_uptime),
                workspace,
            ]);
            row
        })
        .collect();
    let mut out = if items.is_empty() {
        String::new()
    } else {
        crate::devlist::table(&headers, &rows)
    };
    if caches.total() > 0 {
        let parts: Vec<String> = (caches.parts.iter())
            .filter(|(_, b)| *b > 0)
            .map(|(what, b)| format!("{what} {}", fmt_compact(*b)))
            .collect();
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "c  Unused caches  {}  ({})",
            fmt_compact(caches.total()),
            parts.join(", ")
        );
    }
    out
}

/// The line under the table that says what an answer may be.
pub fn hint(items: &[Item], caches: &Caches) -> String {
    let mut choices = Vec::new();
    let n = numbered(items);
    if n > 0 {
        choices.push(match n {
            1 => "1 d delete VM".into(),
            _ => format!("1-{n} d delete VMs"),
        });
        if let Some(i) = items[..n].iter().position(|i| i.images.is_some()) {
            choices.push(format!("{} r reset images", i + 1));
        }
    }
    if caches.total() > 0 {
        choices.push("c collect caches".into());
    }
    choices.push("Enter review".into());
    choices.push("q quit".into());
    format!("{}\n", choices.join("  |  "))
}

/// Read one answer against the selection so far: clauses `<rows> d` (delete), `<rows> r` (reset
/// boot images), `c` (collect the caches), each row a number or a range (`3-5`), separated by
/// commas or spaces. An answer that does not parse leaves the selection as it was.
pub fn parse(line: &str, items: &[Item], caches: &Caches, so_far: &Plan) -> Result<Answer> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(match so_far.is_empty() {
            true => Answer::Quit,
            false => Answer::Review,
        });
    }
    let n = numbered(items);
    let mut plan = so_far.clone();
    let mut rows: Vec<usize> = Vec::new();
    for word in line.split(|c: char| c.is_whitespace() || c == ',') {
        match word {
            "" => {}
            "q" | "quit" => return Ok(Answer::Quit),
            "c" | "caches" => {
                if caches.total() == 0 {
                    bail!("the caches hold nothing to collect");
                }
                plan.caches = true;
            }
            "d" | "delete" | "r" | "reset" => {
                if rows.is_empty() {
                    bail!("`{word}` takes the rows before it, as in `1,3-5 {word}`");
                }
                let reset = word.starts_with('r');
                for i in rows.drain(..) {
                    let item = &items[i];
                    if reset && item.images.is_none() {
                        bail!("{} ({}) has no boot images to reset", i + 1, item.name);
                    }
                    let (into, other) = match reset {
                        true => (&mut plan.reset, &plan.delete),
                        false => (&mut plan.delete, &plan.reset),
                    };
                    if other.contains(&i) {
                        bail!("{} ({}) cannot be both deleted and reset", i + 1, item.name);
                    }
                    into.insert(i);
                }
            }
            _ => rows.extend(range(word, n)?),
        }
    }
    if !rows.is_empty() {
        bail!(
            "say what to do with rows {}: `d` deletes, `r` resets",
            spans(&rows)
        );
    }
    Ok(Answer::Selected(plan))
}

/// The 0-based indices a row word names: `4`, or `3-5`, among rows `1..=n`.
fn range(word: &str, n: usize) -> Result<std::ops::RangeInclusive<usize>> {
    let row = |s: &str| -> Result<usize> {
        match s.parse::<usize>() {
            Ok(i) if (1..=n).contains(&i) => Ok(i - 1),
            Ok(i) if n == 0 => bail!("no row {i}: no row has a number"),
            Ok(i) => bail!("no row {i}: rows are 1-{n}"),
            Err(_) => bail!("`{word}` is not a row, a range or one of d, r, c, q"),
        }
    };
    let (from, to) = match word.split_once('-') {
        Some((from, to)) => (row(from)?, row(to)?),
        None => (row(word)?, row(word)?),
    };
    if from > to {
        bail!("`{word}` runs backwards");
    }
    Ok(from..=to)
}

/// 0-based indices as the rows they number, runs folded: `1,3-5`.
fn spans(indices: &[usize]) -> String {
    let mut sorted = indices.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while let Some(&start) = sorted.get(i) {
        let mut end = start;
        while sorted.get(i + 1) == Some(&(end + 1)) {
            end += 1;
            i += 1;
        }
        out.push(match start == end {
            true => (start + 1).to_string(),
            false => format!("{}-{}", start + 1, end + 1),
        });
        i += 1;
    }
    out.join(",")
}

/// One line saying what the answers so far selected.
pub fn selected(plan: &Plan) -> String {
    let mut parts = Vec::new();
    let rows = |set: &BTreeSet<usize>| spans(&set.iter().copied().collect::<Vec<_>>());
    if !plan.delete.is_empty() {
        parts.push(format!("delete {}", rows(&plan.delete)));
    }
    if !plan.reset.is_empty() {
        parts.push(format!("reset {}", rows(&plan.reset)));
    }
    if plan.caches {
        parts.push("collect the caches".into());
    }
    format!("selected: {}\n", parts.join("; "))
}

/// What the plan will do, each item with what it frees, and the total, to be confirmed. The
/// caches' figure is the dry run's, less the images of the VMs deleted or reset here, which
/// those count already.
pub fn summary(plan: &Plan, items: &[Item], caches: &Caches) -> String {
    let mut out = String::new();
    let mut total = 0u64;
    let width = (plan.delete.iter().chain(&plan.reset))
        .map(|&i| items[i].name.chars().count())
        .max()
        .unwrap_or(0);
    let mut section = |out: &mut String,
                       set: &BTreeSet<usize>,
                       head: &str,
                       bytes: &dyn Fn(&Item) -> Option<u64>| {
        if set.is_empty() {
            return;
        }
        let sum = set.iter().fold(0u64, |t, &i| {
            t.saturating_add(bytes(&items[i]).unwrap_or(0))
        });
        total = total.saturating_add(sum);
        let _ = writeln!(out, "{head} ({}):", fmt_compact(sum));
        for &i in set {
            let _ = writeln!(
                out,
                "  {:<width$}  {}",
                items[i].name,
                crate::devlist::fmt_size(bytes(&items[i]))
            );
        }
    };
    let n = plan.delete.len();
    let head = format!("delete {n} VM{}, with their storage", plural(n));
    section(&mut out, &plan.delete, &head, &|i| i.disk_bytes);
    let n = plan.reset.len();
    let head = format!("reset the boot images of {n} dev environment{}", plural(n));
    section(&mut out, &plan.reset, &head, &|i| i.images);
    if plan.caches {
        let dirs: Vec<&Path> = (plan.delete.iter().chain(&plan.reset))
            .map(|&i| items[i].dir.as_path())
            .collect();
        let bytes = caches.total_besides(&dirs);
        total = total.saturating_add(bytes);
        let _ = writeln!(out, "collect the unused caches ({})", fmt_compact(bytes));
    }
    let _ = writeln!(out, "frees about {}", fmt_compact(total));
    out
}

fn plural(n: usize) -> &'static str {
    match n {
        1 => "",
        _ => "s",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: u64 = 1 << 30;

    fn item(name: &str, status: &str, disk: u64, images: Option<u64>) -> Item {
        Item {
            name: name.into(),
            dir: PathBuf::from("/state/dev").join(name),
            id: (0, 0),
            status: status.into(),
            at_rest: status != "running",
            disk_bytes: Some(disk),
            images,
            idle_secs: Some(11 * 86_400),
            workspace: Some(PathBuf::from("/home/me/src").join(name)),
            workspace_gone: false,
        }
    }

    fn host() -> (Vec<Item>, Caches) {
        let mut items = vec![
            item("virtkit", "running", 30 * G, None),
            item("small", "stopped", G, Some(G / 2)),
            Item {
                idle_secs: None,
                workspace: None,
                ..item("leftover", "never booted", 24 << 10, None)
            },
            Item {
                workspace_gone: true,
                ..item("big", "stopped", 20 * G, Some(7 * G))
            },
            item("scratch", "stopped", 3 * G, None),
        ];
        order(&mut items);
        let caches = Caches {
            parts: vec![("build cache", 2 * G), ("images", G), ("chunks", 0)],
            images: Vec::new(),
        };
        (items, caches)
    }

    fn names(items: &[Item]) -> Vec<&str> {
        items.iter().map(|i| i.name.as_str()).collect()
    }

    /// The largest at rest takes row 1; a running VM goes last, without a number.
    #[test]
    fn rows_at_rest_are_numbered_largest_first() {
        let (items, _) = host();
        assert_eq!(
            names(&items),
            ["big", "scratch", "small", "leftover", "virtkit"]
        );
        assert_eq!(numbered(&items), 4);
    }

    #[test]
    fn the_table_numbers_flags_and_folds() {
        let (items, caches) = host();
        let table = render(&items, &caches, Some(Path::new("/home/me")));
        let expected = "\
#  NAME      STATUS        ON_DISK  IMAGES  LAST_USED  WORKSPACE
1  big       stopped       20.0G    7.0G    11d0h      ~/src/big (gone)
2  scratch   stopped       3.0G     -       11d0h      ~/src/scratch
3  small     stopped       1.0G     512M    11d0h      ~/src/small
4  leftover  never booted  24K      -       -          -
   virtkit   running       30.0G    -       11d0h      ~/src/virtkit

c  Unused caches  3.0G  (build cache 2.0G, images 1.0G)
";
        assert_eq!(table, expected);
        assert_eq!(
            hint(&items, &caches),
            "1-4 d delete VMs  |  1 r reset images  |  c collect caches  |  Enter review  |  q quit\n"
        );
    }

    /// Empty caches take no row, and an empty host offers nothing.
    #[test]
    fn nothing_to_offer_says_so() {
        let caches = Caches::default();
        assert_eq!(render(&[], &caches, None), "");
        assert_eq!(hint(&[], &caches), "Enter review  |  q quit\n");
        assert_eq!(
            parse("", &[], &caches, &Plan::default()).unwrap(),
            Answer::Quit
        );
    }

    fn select(line: &str) -> Result<Plan> {
        let (items, caches) = host();
        match parse(line, &items, &caches, &Plan::default())? {
            Answer::Selected(plan) => Ok(plan),
            other => bail!("{other:?}"),
        }
    }

    fn set(rows: &[usize]) -> BTreeSet<usize> {
        rows.iter().copied().collect()
    }

    #[test]
    fn clauses_ranges_and_commas_combine() {
        let plan = select("1,2 d 3 r c").unwrap();
        assert_eq!(plan.delete, set(&[0, 1]));
        assert_eq!(plan.reset, set(&[2]));
        assert!(plan.caches);
        assert_eq!(select("2-4 delete").unwrap().delete, set(&[1, 2, 3]));
        assert_eq!(select(" 1 , 3  r ").unwrap().reset, set(&[0, 2]));
        assert_eq!(
            select("caches").unwrap(),
            Plan {
                caches: true,
                ..Plan::default()
            }
        );
    }

    #[test]
    fn answers_add_up_until_an_empty_one() {
        let (items, caches) = host();
        let Answer::Selected(first) = parse("1 d", &items, &caches, &Plan::default()).unwrap()
        else {
            panic!("not a selection");
        };
        let Answer::Selected(both) = parse("3 r", &items, &caches, &first).unwrap() else {
            panic!("not a selection");
        };
        assert_eq!(
            (both.delete.clone(), both.reset.clone()),
            (set(&[0]), set(&[2]))
        );
        assert_eq!(selected(&both), "selected: delete 1; reset 3\n");
        assert_eq!(parse("", &items, &caches, &both).unwrap(), Answer::Review);
        assert_eq!(parse(" q ", &items, &caches, &both).unwrap(), Answer::Quit);
        assert_eq!(
            parse("1 d q", &items, &caches, &both).unwrap(),
            Answer::Quit
        );
        // A bad answer leaves the selection as it was, for the next one.
        assert!(parse("2 r", &items, &caches, &both).is_err());
    }

    /// An IMAGES column with nothing in it and caches that hold nothing are left out.
    #[test]
    fn the_table_leaves_out_what_is_empty() {
        let (items, caches) = host();
        assert!(!render(&items[1..2], &caches, None).contains("IMAGES"));
        assert_eq!(
            render(&[], &caches, None),
            "c  Unused caches  3.0G  (build cache 2.0G, images 1.0G)\n"
        );
    }

    #[test]
    fn the_hint_offers_only_what_applies() {
        let (items, caches) = host();
        assert_eq!(
            hint(&items[1..2], &Caches::default()),
            "1 d delete VM  |  Enter review  |  q quit\n"
        );
        assert_eq!(
            hint(&[], &caches),
            "c collect caches  |  Enter review  |  q quit\n"
        );
        assert!(hint(&items[1..], &caches).contains("1-3 d delete VMs  |  2 r"));
    }

    #[test]
    fn a_bad_answer_says_why() {
        let err = |line: &str| select(line).unwrap_err().to_string();
        assert_eq!(err("5 d"), "no row 5: rows are 1-4");
        assert_eq!(err("0 d"), "no row 0: rows are 1-4");
        assert_eq!(err("3-2 d"), "`3-2` runs backwards");
        assert_eq!(err("x d"), "`x` is not a row, a range or one of d, r, c, q");
        assert_eq!(
            err("1-x d"),
            "`1-x` is not a row, a range or one of d, r, c, q"
        );
        assert_eq!(err("d"), "`d` takes the rows before it, as in `1,3-5 d`");
        assert_eq!(
            err("1 2-3"),
            "say what to do with rows 1-3: `d` deletes, `r` resets"
        );
        assert_eq!(err("2 r"), "2 (scratch) has no boot images to reset");
        assert_eq!(err("4 r"), "4 (leftover) has no boot images to reset");
        assert_eq!(err("1 d 1 r"), "1 (big) cannot be both deleted and reset");
        let no_caches = parse("c", &host().0, &Caches::default(), &Plan::default());
        assert_eq!(
            no_caches.unwrap_err().to_string(),
            "the caches hold nothing to collect"
        );
    }

    #[test]
    fn spans_fold_runs() {
        assert_eq!(spans(&[4, 0, 2, 3, 3]), "1,3-5");
        assert_eq!(spans(&[]), "");
        assert_eq!(spans(&[7]), "8");
    }

    #[test]
    fn the_summary_adds_up_what_goes() {
        let (items, caches) = host();
        let plan = select("1,2 d 3 r c").unwrap();
        let expected = "\
delete 2 VMs, with their storage (23.0G):
  big      20.0G
  scratch  3.0G
reset the boot images of 1 dev environment (512M):
  small    512M
collect the unused caches (3.0G)
frees about 26.5G
";
        assert_eq!(summary(&plan, &items, &caches), expected);
    }

    /// The boot images the caches would take of a VM deleted or reset here count once.
    #[test]
    fn the_summary_counts_boot_images_once() {
        let (items, mut caches) = host();
        caches.parts.push(("dev images", 9 * G));
        caches.images = vec![
            (PathBuf::from("/state/dev/big"), 7 * G),
            (PathBuf::from("/state/dev/small"), G / 2),
            (PathBuf::from("/state/dev/other"), G + G / 2),
        ];
        let plan = select("1 d 3 r c").unwrap();
        let expected = "\
delete 1 VM, with their storage (20.0G):
  big    20.0G
reset the boot images of 1 dev environment (512M):
  small  512M
collect the unused caches (4.5G)
frees about 25.0G
";
        assert_eq!(summary(&plan, &items, &caches), expected);
        let caches_only = select("c").unwrap();
        assert!(summary(&caches_only, &items, &caches).ends_with("frees about 12.0G\n"));
    }

    /// So do the root images a run's state dir holds, which `vk gc` counts as run images.
    #[test]
    fn the_summary_counts_run_images_once() {
        let (items, mut caches) = host();
        caches.parts.push(("run images", 2 * G));
        caches.images = vec![(PathBuf::from("/state/dev/scratch"), 2 * G)];
        let at = items.iter().position(|i| i.name == "scratch").unwrap() + 1;
        let plan = select(&format!("{at} d c")).unwrap();
        let got = summary(&plan, &items, &caches);
        assert!(got.contains("collect the unused caches (3.0G)"), "{got}");
        assert!(got.ends_with("frees about 6.0G\n"), "{got}");
    }
}
