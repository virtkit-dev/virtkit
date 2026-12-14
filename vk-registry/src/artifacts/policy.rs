//! Publication roots' write policies (`[[publish.root]]`): which paths any allowed writer may
//! change, which change only in pipeline order, which are created once, and which top
//! directories take a batch whole or not at all.

use std::collections::BTreeMap;

use anyhow::{Result, bail};

use super::quota::Quota;

pub use vk_hub_proto::token::RESERVED_ROOTS;

/// A `/`-separated path pattern, matched against a path from the root, its top directory
/// first. `**` matches zero or more names. Within a name, `*` matches zero or more characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathGlob {
    text: String,
    parts: Vec<Part>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    /// `**`.
    Any,
    Name(String),
}

impl PathGlob {
    /// Names cannot be empty, `.` or `..`, or contain control characters or backslashes.
    /// `**` must occupy a whole name.
    pub fn parse(text: &str) -> Result<PathGlob> {
        let parts = text
            .split('/')
            .map(|n| match n {
                "**" => Ok(Part::Any),
                "" | "." | ".." => bail!("{text:?}: a name is empty, . or .."),
                _ if n.contains("**") => bail!("{text:?}: ** stands for whole names only"),
                _ if n.chars().any(|c| c.is_control() || c == '\\') => {
                    bail!("{text:?}: names cannot contain control characters or backslashes")
                }
                _ => Ok(Part::Name(n.to_string())),
            })
            .collect::<Result<_>>()?;
        Ok(PathGlob {
            text: text.to_string(),
            parts,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether it is a single name, as a top directory's pattern is.
    fn is_one_name(&self) -> bool {
        matches!(self.parts[..], [Part::Name(_)])
    }

    /// Whether `names`, a path from the root, matches.
    pub fn matches(&self, names: &[impl AsRef<str>]) -> bool {
        fn walk(parts: &[Part], names: &[impl AsRef<str>]) -> bool {
            match parts.split_first() {
                None => names.is_empty(),
                Some((Part::Any, rest)) => (0..=names.len()).any(|skip| walk(rest, &names[skip..])),
                Some((Part::Name(p), rest)) => names
                    .split_first()
                    .is_some_and(|(n, more)| name_matches(p, n.as_ref()) && walk(rest, more)),
            }
        }
        walk(&self.parts, names)
    }
}

/// Whether `name` matches `pattern`, each `*` in it standing for any run of characters.
fn name_matches(pattern: &str, name: &str) -> bool {
    let mut pieces = pattern.split('*');
    let first = pieces.next().unwrap_or("");
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let pieces: Vec<&str> = pieces.collect();
    let Some((last, middle)) = pieces.split_last() else {
        return rest.is_empty();
    };
    for piece in middle {
        match rest.find(piece) {
            Some(at) => rest = &rest[at + piece.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// Who reads a publication root on the distribution listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Access {
    /// A distribution key whose scope names the root, over HTTPS.
    #[default]
    Key,
    /// Anyone.
    Anonymous,
}

/// A publication root's write policies; a root none configures takes no writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishRoot {
    pub name: String,
    /// Paths any writer allowed there may replace, link or (unless ordered) remove; any other
    /// file or link changes only by the pipeline that added it.
    pub mutable: Vec<PathGlob>,
    /// Paths a replace or link sets in pipeline order: an older pipeline's is skipped. Jobs
    /// cannot remove ordered paths.
    pub ordered: Vec<PathGlob>,
    /// Paths added once, whole. Only maintenance can remove an existing create-once entry or
    /// its contents.
    pub create_once: Vec<PathGlob>,
    /// Top directories where a stale batch changes nothing.
    pub atomic: Vec<PathGlob>,
    /// Quotas by top directory, by path below one (a subquota, charged inside its top
    /// directory's own), and `*` for each top directory none names.
    pub quota: BTreeMap<String, Quota>,
    /// Who reads it on the distribution listener.
    pub access: Access,
    /// Whether the plain HTTP distribution listener serves it too (anonymous roots only).
    pub http: bool,
}

impl PublishRoot {
    /// Check the root name and the patterns for atomic directories.
    pub fn check(&self) -> Result<()> {
        if !vk_hub_proto::token::valid_root_name(&self.name) {
            bail!(
                "{:?} is not a root name: lowercase letters and digits joined by '.', '_' or \
                 '-', not tags, manifests or blobs",
                self.name
            );
        }
        if RESERVED_ROOTS.contains(&self.name.as_str()) {
            bail!(
                "{:?} cannot name a publication root: reserved for source or path types ({})",
                self.name,
                RESERVED_ROOTS.join(", ")
            );
        }
        if let Some(g) = self.atomic.iter().find(|g| !g.is_one_name()) {
            bail!("atomic = {:?}: a top directory's name", g.as_str());
        }
        for (path, quota) in &self.quota {
            if quota.is_none() {
                bail!("quota {path:?}: neither bytes nor entries");
            }
            if path == "*" {
                continue;
            }
            let mut names = path.split('/');
            let top = names.next().unwrap_or_default();
            let below: Vec<&str> = names.collect();
            if vk_hub_proto::token::publication_repository(&self.name, top).is_none()
                || below
                    .iter()
                    .any(|n| !super::objects::valid_name(n) || n.contains('*'))
                || below.len() >= super::objects::MAX_DEPTH as usize
            {
                bail!(
                    "quota {path:?}: a top directory, a path below one of at most {} names, or *",
                    super::objects::MAX_DEPTH
                );
            }
        }
        Ok(())
    }

    /// Top directory `top`'s quota, and its subquotas by their names below it.
    pub fn quotas(&self, top: &str) -> (Quota, Vec<(Vec<String>, Quota)>) {
        let own = self
            .quota
            .get(top)
            .or_else(|| self.quota.get("*"))
            .copied()
            .unwrap_or_default();
        let subs = self
            .quota
            .iter()
            .filter_map(|(path, q)| {
                let below = path.strip_prefix(top)?.strip_prefix('/')?;
                Some((below.split('/').map(str::to_string).collect(), *q))
            })
            .collect();
        (own, subs)
    }

    pub fn mutable(&self, names: &[impl AsRef<str>]) -> bool {
        self.mutable.iter().any(|g| g.matches(names))
    }

    pub fn ordered(&self, names: &[impl AsRef<str>]) -> bool {
        self.ordered.iter().any(|g| g.matches(names))
    }

    pub fn create_once(&self, names: &[impl AsRef<str>]) -> bool {
        self.create_once.iter().any(|g| g.matches(names))
    }

    pub fn atomic(&self, top: &str) -> bool {
        self.atomic.iter().any(|g| g.matches(&[top]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(glob: &str, path: &str) -> bool {
        let names: Vec<&str> = path.split('/').collect();
        PathGlob::parse(glob).unwrap().matches(&names)
    }

    #[test]
    fn globs_match_names_and_depths() {
        assert!(matches("ci-iso/*/latest*", "ci-iso/main/latest.iso"));
        assert!(matches("ci-iso/*/latest*", "ci-iso/main/latest"));
        assert!(!matches("ci-iso/*/latest*", "ci-iso/main/x/latest"));
        assert!(!matches("ci-iso/*/latest*", "ci-iso/latest"));
        assert!(matches("**/latest*", "ci-doc/a/b/latest-html"));
        assert!(matches("**/latest*", "latest"));
        assert!(matches("repo/pool/**", "repo/pool/m/mypkg/x.deb"));
        assert!(matches("repo/pool/**", "repo/pool"));
        assert!(matches(
            "repo/dists-snapshots/*/**/latest",
            "repo/dists-snapshots/stable/main/latest"
        ));
        assert!(matches(
            "repo/dists-snapshots/*/**/latest",
            "repo/dists-snapshots/stable/others/a_b/latest"
        ));
        assert!(!matches("delivery/*", "delivery"));
        assert!(matches("delivery/*", "delivery/1.0"));
        assert!(matches("a*b*c", "abc"));
        assert!(matches("a*b*c", "a-b-b-c"));
        assert!(!matches("a*b*c", "a-c-b"));
        assert!(!matches("ab*ba", "aba"));
        for bad in ["", "a//b", "a/./b", "../a", "a**", "a\\b"] {
            assert!(PathGlob::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_root_is_named_and_lists_top_directories_as_atomic() {
        let glob = |s: &str| PathGlob::parse(s).unwrap();
        let mut root = PublishRoot {
            name: "release".into(),
            atomic: vec![glob("repo")],
            ..Default::default()
        };
        root.check().unwrap();
        assert!(root.atomic("repo") && !root.atomic("iso"));
        root.atomic = vec![glob("repo/pool")];
        assert!(root.check().is_err());
        root.atomic.clear();
        for bad in ["Release", "blobs", "tags", "manifests"] {
            root.name = bad.into();
            assert!(root.check().is_err(), "{bad}");
        }
    }
}
