//! Directory grants: which publication-root directories a placed job may write, from the hub
//! config's `[[subject]]` tables.
//!
//! A subject matches an enrollment ID and a project ID or path glob. Ref and job name globs
//! match independently of `protected`, which filters by the status the relay reports. GitLab
//! controls who can push to a branch. `{product}` expands once per configured product. `{branch}`
//! preserves the branch name and `{ref_}` replaces `/` with `_`. Both require a relay-confirmed
//! branch, and a template holds at most one of them: the entry it resolves to is the one the
//! job's ref owns ([`DirGrant::owned`]). A placeholder stands for a whole root or entry name,
//! and is expanded once, from the template, its value taken literally. An expansion naming a
//! root or top directory the registry cannot store ([`DirGrant::publishable`]) grants nothing.
//!
//! A branch subject can have a [`ShareRule`]. The rule selects the jobs and source branches
//! that may share files with the subject's target branches ([`shares`]).

use serde::{Deserialize, Serialize};
use vk_hub_proto::job::{CiJob, RefType, valid_pipeline_source};
use vk_hub_proto::token::{
    DirGrant, MAX_DIR_GRANTS, MAX_DIR_LEN, MAX_SHARE_REFS, RESERVED_ROOTS, Shares, Trust,
    valid_root_name,
};

use crate::subject::{check_glob, glob_match};

/// The most `[[subject]]` tables the config may hold.
pub const MAX_SUBJECTS: usize = 256;

/// Limit each stored subject's `refs`, `jobs` and `products` lists to bound per-job work
/// during placement. This limit does not apply to `hub.toml`.
pub const MAX_SELECTORS: usize = 64;

/// A `[[subject]]` table, as written in hub.toml or stored by `vk-hub subjects set`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirSubject {
    /// Enrollment ID from `vk-hub gitlabs list`. Reusing an instance name gives a new ID.
    pub gitlab: String,
    pub project: ProjectSel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_type: Option<RefType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected: Option<bool>,
    /// Ref globs, one of which the job's ref must match; empty for any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    /// Job name globs, one of which the job's name must match; empty for any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<String>,
    /// Match any listed pipeline source (`push`, `schedule`, ...). Empty disables this filter.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source: Vec<String>,
    /// What `{product}` takes, each in turn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub products: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant: Vec<DirRule>,
    /// Which job may share files with the subject's branches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<ShareRule>,
    /// Ordered alternatives to `grant` and `share`. If no route matches, this subject
    /// grants no directories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route: Vec<DirRoute>,
}

/// A route narrows the filters on its [`DirSubject`]. The first match wins even if
/// its grant list is empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirRoute {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_type: Option<RefType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant: Vec<DirRule>,
    /// Which job may share files with the route's branches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<ShareRule>,
}

/// The most routes a [`DirSubject`] holds.
pub const MAX_ROUTES: usize = 32;

/// The selectors a subject or a route applies to a job.
struct Selectors<'a> {
    ref_type: Option<RefType>,
    protected: Option<bool>,
    refs: &'a [String],
    jobs: &'a [String],
    source: &'a [String],
}

impl Selectors<'_> {
    fn check(&self) -> Result<(), String> {
        for glob in self.refs {
            check_glob(glob)?;
        }
        for glob in self.jobs {
            check_job_glob(glob)?;
        }
        if let Some(s) = self.source.iter().find(|s| !valid_pipeline_source(s)) {
            return Err(format!(
                "source {s:?}: a GitLab pipeline source such as push, schedule, web or api"
            ));
        }
        Ok(())
    }

    fn matches(&self, job: &DirJob) -> bool {
        let any = |globs: &[String], text: &str| {
            globs.is_empty() || globs.iter().any(|g| glob_match(g, text))
        };
        self.ref_type.is_none_or(|t| job.ref_type == Some(t))
            && self.protected.is_none_or(|p| p == job.protected)
            && any(self.refs, &job.git_ref)
            && any(self.jobs, &job.job_name)
            && (self.source.is_empty()
                || job
                    .pipeline_source
                    .as_ref()
                    .is_some_and(|s| self.source.contains(s)))
    }

    fn is_empty(&self) -> bool {
        self.ref_type.is_none()
            && self.protected.is_none()
            && self.refs.is_empty()
            && self.jobs.is_empty()
            && self.source.is_empty()
    }

    fn describe(&self, who: &mut Vec<String>) {
        if let Some(t) = self.ref_type {
            who.push(match t {
                RefType::Branch => "branches".to_string(),
                RefType::Tag => "tags".to_string(),
            });
        }
        match self.protected {
            Some(true) => who.push("protected".to_string()),
            Some(false) => who.push("unprotected".to_string()),
            None => {}
        }
        if !self.refs.is_empty() {
            who.push(format!("refs {}", self.refs.join(" ")));
        }
        if !self.jobs.is_empty() {
            who.push(format!("jobs {}", self.jobs.join(" | ")));
        }
        if !self.source.is_empty() {
            who.push(format!("source {}", self.source.join(" ")));
        }
    }
}

impl DirRoute {
    fn selectors(&self) -> Selectors<'_> {
        Selectors {
            ref_type: self.ref_type,
            protected: self.protected,
            refs: &self.refs,
            jobs: &self.jobs,
            source: &self.source,
        }
    }
}

/// Grants from a subject or its first matching route.
#[derive(Clone, Copy, Debug)]
pub struct Applied<'a> {
    /// The route's index, when the subject has routes.
    pub route: Option<usize>,
    pub grant: &'a [DirRule],
}

/// A [`DirSubject`]'s share rule selects the jobs that may share files with its target branches.
/// A push of the job's commit starts the target pipeline. The registry delivers the files
/// when both branches have the same protection. A rule with `protection = "any"` also allows
/// delivery when their protection differs. If the subject or route sets `protected`, the job's
/// branch must match that setting too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRule {
    /// Source ref glob, e.g. `integration/{target}/*`. No `*` may precede `{target}`.
    /// Without `{target}`, the job may share with every other branch named literally in `refs`.
    pub from: String,
    /// A glob of the name of the job that may share files. The job's ref must match `from`.
    pub issuer: String,
    /// Whether the source and target branches must have the same protection in GitLab.
    #[serde(default, skip_serializing_if = "Protection::is_same")]
    pub protection: Protection,
}

/// Shown after a share rule or a target branch that `protection = "any"` applies to.
pub const ANY_PROTECTION: &str = ", even if only one of the two branches is protected";

/// Whether a [`ShareRule`] requires matching branch protection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protection {
    /// Both branches must be protected or both must be unprotected.
    #[default]
    Same,
    /// The branches may differ in protection. This allows sharing with branches protected only
    /// against deletion. GitLab also gives those branches access to protected CI/CD variables.
    Any,
}

impl Protection {
    fn is_same(&self) -> bool {
        *self == Protection::Same
    }
}

const TARGET: &str = "{target}";

impl ShareRule {
    /// `protected` comes from the rule's subject or route.
    fn check(&self, protected: Option<bool>) -> Result<(), String> {
        let from = &self.from;
        let literal = from.replacen(TARGET, "t", 1);
        if literal.contains(['{', '}']) {
            return Err(format!(
                "share: `from` = {from:?} can contain only the placeholder {TARGET}, once"
            ));
        }
        check_glob(&literal).map_err(|e| format!("share: `from`: {e}"))?;
        if from
            .split_once(TARGET)
            .is_some_and(|(before, _)| before.contains('*'))
        {
            return Err(format!(
                "share: `from` = {from:?} has a '*' before {TARGET}: put {TARGET} before the first \
                 '*'"
            ));
        }
        check_job_glob(&self.issuer).map_err(|e| format!("share: `issuer`: {e}"))?;
        if self.protection == Protection::Any && protected.is_some() {
            return Err(
                "share: `protection = \"any\"` cannot be used where `protected` is set: remove \
                 `protected`, or move the share rule to another subject that does not set \
                 `protected`"
                    .into(),
            );
        }
        Ok(())
    }

    /// Append [`ANY_PROTECTION`] to the rule description only for `protection = "any"`.
    pub fn protection_text(&self) -> &'static str {
        match self.protection {
            Protection::Same => "",
            Protection::Any => ANY_PROTECTION,
        }
    }

    /// The branches matching `refs` that a job on the ref `source` may share with.
    fn targets(&self, refs: &[String], source: &str) -> Vec<String> {
        let named = |target: &str| {
            !target.is_empty()
                && !target.contains('*')
                && target != source
                && refs.iter().any(|g| glob_match(g, target))
        };
        let Some((before, after)) = self.from.split_once(TARGET) else {
            if !glob_match(&self.from, source) {
                return Vec::new();
            }
            return (refs.iter()).filter(|r| named(r)).cloned().collect();
        };
        let Some(rest) = source.strip_prefix(before) else {
            return Vec::new();
        };
        (rest.char_indices().map(|(at, _)| at))
            .chain([rest.len()])
            .filter(|&at| named(&rest[..at]) && glob_match(after, &rest[at..]))
            .map(|at| rest[..at].to_string())
            .collect()
    }
}

/// The project a [`DirSubject`] selects: a path glob, or an ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProjectSel {
    Id(u64),
    Path(String),
}

/// One of a [`DirSubject`]'s grants, its `dir` a template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "RuleInput")]
pub struct DirRule {
    pub dir: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trust: Vec<Trust>,
}

/// A [`DirRule`] as written in `hub.toml`, a stored subject or an admin API request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleInput {
    dir: String,
    /// Refused, whatever its value. Before 0.143, only a child pipeline could use a grant with
    /// `via`: if it were ignored, the job itself could use the grant.
    #[serde(default, rename = "via", deserialize_with = "refuse_via")]
    _via: (),
    #[serde(default)]
    trust: Vec<Trust>,
}

impl From<RuleInput> for DirRule {
    fn from(rule: RuleInput) -> DirRule {
        DirRule {
            dir: rule.dir,
            trust: rule.trust,
        }
    }
}

fn refuse_via<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "grants with `via` are no longer supported: remove this grant. Child pipelines publish with \
         their own grants, and `vk-agent share --to child --write` lets them write files of the \
         parent pipeline",
    ))
}

/// What a job is, as subjects select it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirJob {
    /// Its instance's enrollment ID.
    pub gitlab: String,
    pub project_id: u64,
    pub project_path: String,
    /// The ref's kind, only when its relay asserted it.
    pub ref_type: Option<RefType>,
    pub git_ref: String,
    pub protected: bool,
    pub job_name: String,
    /// Pipeline source reported by the relay from GitLab's API, or `None` if unknown.
    pub pipeline_source: Option<String>,
}

impl DirJob {
    /// GitLab job `ci` of the instance enrolled as `gitlab`.
    pub fn of(gitlab: &str, ci: &CiJob) -> Self {
        DirJob {
            gitlab: gitlab.to_string(),
            project_id: ci.job.project_id,
            project_path: ci.job.project_path.clone(),
            ref_type: ci.sources.asserted_ref_type(),
            git_ref: ci.sources.git_ref.clone(),
            protected: ci.sources.protected == Some(true),
            job_name: ci.job.name.clone(),
            pipeline_source: (ci.job.pipeline_source.clone()).filter(|s| valid_pipeline_source(s)),
        }
    }
}

/// The placeholders a template may hold, each standing for a whole root or entry name.
const PLACEHOLDERS: [&str; 3] = ["{product}", "{branch}", "{ref_}"];

/// The placeholders a job's ref fills.
const REF_PLACEHOLDERS: [&str; 2] = ["{branch}", "{ref_}"];

/// Job names can contain spaces (`build iso: [amd64]`). Reject only empty or overlong
/// globs and those containing control characters.
fn check_job_glob(glob: &str) -> Result<(), String> {
    if glob.is_empty() || glob.len() > MAX_DIR_LEN || glob.chars().any(char::is_control) {
        return Err(format!("jobs: {glob:?} is not a job name glob"));
    }
    Ok(())
}

/// `template`'s root and path names, and whether its path ends with `/`.
fn split_template(template: &str) -> (&str, Vec<&str>, bool) {
    let (root, path) = template.split_once(':').unwrap_or((template, ""));
    let (names, whole) = match path.strip_suffix('/') {
        Some(names) => (names, true),
        None => (path, false),
    };
    (root, names.split('/').collect(), whole)
}

impl DirSubject {
    /// Validate the subject and its grant templates.
    pub fn check(&self) -> Result<(), String> {
        if !vk_hub_proto::valid_id(&self.gitlab) {
            return Err(format!(
                "gitlab = {:?}: an instance's enrollment ID, as `vk-hub gitlabs list` shows it",
                self.gitlab
            ));
        }
        match &self.project {
            ProjectSel::Id(0) => return Err("project = 0 is no project".to_string()),
            ProjectSel::Id(_) => {}
            ProjectSel::Path(glob) => check_glob(glob)?,
        }
        self.selectors().check()?;
        if let Some(p) = self.products.iter().find(|p| !valid_root_name(p)) {
            return Err(format!(
                "product {p:?}: a root's name, lowercase letters and digits joined by '.', \
                 '_' or '-', not tags, manifests or blobs"
            ));
        }
        if !self.route.is_empty() {
            return self.check_routes();
        }
        if self.grant.is_empty() && self.share.is_none() {
            return Err(
                "a subject needs at least one `grant`, a `share` rule or a `route`".to_string(),
            );
        }
        if let Some(rule) = &self.share {
            if self.ref_type != Some(RefType::Branch) || self.refs.is_empty() {
                return Err(
                    "a subject with a share rule needs ref_type = \"branch\" and refs".to_string(),
                );
            }
            rule.check(self.protected)?;
        }
        if self.grant.len() > MAX_DIR_GRANTS {
            return Err(format!("a subject grants at most {MAX_DIR_GRANTS} dirs"));
        }
        for rule in &self.grant {
            self.check_rule(rule, self.ref_type)?;
        }
        Ok(())
    }

    fn check_routes(&self) -> Result<(), String> {
        if !self.grant.is_empty() || self.share.is_some() {
            return Err(
                "a subject with routes cannot have a `grant` or `share` outside its routes: \
                 move them into a route"
                    .to_string(),
            );
        }
        if self.route.len() > MAX_ROUTES {
            return Err(format!("a subject has at most {MAX_ROUTES} routes"));
        }
        let last = self.route.len() - 1;
        for (i, route) in self.route.iter().enumerate() {
            let n = i + 1;
            let selectors = route.selectors();
            selectors.check().map_err(|e| format!("route {n}: {e}"))?;
            if i < last && selectors.is_empty() {
                return Err(format!(
                    "route {n} selects every job the subject does, so the routes after it \
                     never apply"
                ));
            }
            fn differ<T: PartialEq>(a: Option<T>, b: Option<T>) -> bool {
                a.is_some() && b.is_some() && a != b
            }
            for (what, contradicts) in [
                ("ref_type", differ(self.ref_type, route.ref_type)),
                ("protected", differ(self.protected, route.protected)),
            ] {
                if contradicts {
                    return Err(format!(
                        "route {n}: its {what} contradicts the subject's, so it never applies"
                    ));
                }
            }
            if route.grant.len() > MAX_DIR_GRANTS {
                return Err(format!(
                    "route {n}: a route grants at most {MAX_DIR_GRANTS} dirs"
                ));
            }
            let ref_type = route.ref_type.or(self.ref_type);
            for rule in &route.grant {
                self.check_rule(rule, ref_type)
                    .map_err(|e| format!("route {n}: {e}"))?;
            }
            if let Some(rule) = &route.share {
                let refs = if route.refs.is_empty() {
                    &self.refs
                } else {
                    &route.refs
                };
                if ref_type != Some(RefType::Branch) || refs.is_empty() {
                    return Err(format!(
                        "route {n}: a share rule needs ref_type = \"branch\" and refs, in the \
                         route or in its subject"
                    ));
                }
                rule.check(route.protected.or(self.protected))
                    .map_err(|e| format!("route {n}: {e}"))?;
            }
        }
        Ok(())
    }

    fn selectors(&self) -> Selectors<'_> {
        Selectors {
            ref_type: self.ref_type,
            protected: self.protected,
            refs: &self.refs,
            jobs: &self.jobs,
            source: &self.source,
        }
    }

    /// Whether the subject or any of its routes selects by pipeline source.
    fn selects_source(&self) -> bool {
        !self.source.is_empty() || self.route.iter().any(|r| !r.source.is_empty())
    }

    fn check_rule(&self, rule: &DirRule, ref_type: Option<RefType>) -> Result<(), String> {
        let dir = &rule.dir;
        let (root, names, _) = split_template(dir);
        for name in std::iter::once(root).chain(names.iter().copied()) {
            if name.contains(['{', '}']) && !PLACEHOLDERS.contains(&name) {
                return Err(format!(
                    "dir {dir:?}: a placeholder is one of {} and stands for a whole name",
                    PLACEHOLDERS.join(", ")
                ));
            }
        }
        if REF_PLACEHOLDERS.contains(&root) {
            return Err(format!("dir {dir:?}: a root is no branch"));
        }
        if names
            .iter()
            .filter(|n| REF_PLACEHOLDERS.contains(n))
            .count()
            > 1
        {
            return Err(format!(
                "dir {dir:?}: at most one {{branch}} or {{ref_}}, whose entry the job's ref owns"
            ));
        }
        if dir.contains("{product}") && self.products.is_empty() {
            return Err(format!(
                "dir {dir:?}: {{product}} needs the subject's products"
            ));
        }
        if (dir.contains("{branch}") || dir.contains("{ref_}")) && ref_type != Some(RefType::Branch)
        {
            return Err(format!(
                "dir {dir:?}: {{branch}} and {{ref_}} need ref_type = \"branch\""
            ));
        }
        let mut trust = rule.trust.clone();
        trust.sort();
        trust.dedup();
        let sample = DirGrant {
            dir: dir
                .replace("{product}", "p")
                .replace("{branch}", "b")
                .replace("{ref_}", "b"),
            owned: None,
            via: None,
            trust,
        };
        if !sample.publishable() {
            return Err(format!(
                "dir {dir:?}: expected <root>:<path>, the root a lowercase name but tags, \
                 manifests or blobs, the path names of printable characters but '*' or '\\', \
                 none '.' or '..', the first a top directory of letters, digits, '.', '_' and \
                 '-', a name '*' standing for any, a trailing '/' for a whole directory"
            ));
        }
        // Check every product used as a root. Products below the root may use reserved names.
        let roots: Vec<&str> = match root {
            "{product}" => self.products.iter().map(String::as_str).collect(),
            root => vec![root],
        };
        if let Some(root) = roots.into_iter().find(|r| RESERVED_ROOTS.contains(r)) {
            return Err(reserved_root(root));
        }
        Ok(())
    }

    /// Enforce [`MAX_SELECTORS`] on each selector list and run [`Self::check`].
    pub fn check_stored(&self) -> Result<(), String> {
        let mut lists = vec![
            ("refs", self.refs.len()),
            ("jobs", self.jobs.len()),
            ("source", self.source.len()),
            ("products", self.products.len()),
        ];
        for r in &self.route {
            lists.extend([
                ("refs", r.refs.len()),
                ("jobs", r.jobs.len()),
                ("source", r.source.len()),
            ]);
        }
        for (what, n) in lists {
            if n > MAX_SELECTORS {
                return Err(format!("{what}: at most {MAX_SELECTORS}"));
            }
        }
        self.check()
    }

    /// Summarize job selectors and grants on one line for the audit log and
    /// `vk-hub subjects list`.
    pub fn summary(&self) -> String {
        let mut who = vec![
            format!("gitlab {}", self.gitlab),
            match &self.project {
                ProjectSel::Id(id) => format!("project {id}"),
                ProjectSel::Path(glob) => format!("projects {glob}"),
            },
        ];
        self.selectors().describe(&mut who);
        let what = |grant: &[DirRule], share: Option<&ShareRule>| {
            let mut what: Vec<String> = (grant.iter())
                .map(|r| {
                    dir_text(&DirGrant {
                        dir: r.dir.clone(),
                        owned: None,
                        via: None,
                        trust: r.trust.clone(),
                    })
                })
                .collect();
            if let Some(rule) = share {
                what.push(format!(
                    "files shared by job {} of branch {}{}",
                    rule.issuer,
                    rule.from,
                    rule.protection_text()
                ));
            }
            if what.is_empty() {
                "nothing".to_string()
            } else {
                what.join(", ")
            }
        };
        let mut text = if self.route.is_empty() {
            format!(
                "{}: {}",
                who.join(", "),
                what(&self.grant, self.share.as_ref())
            )
        } else {
            let routes: Vec<String> = (self.route.iter().enumerate())
                .map(|(i, r)| {
                    let mut when = Vec::new();
                    r.selectors().describe(&mut when);
                    let when = if when.is_empty() {
                        "otherwise".to_string()
                    } else {
                        when.join(", ")
                    };
                    format!(
                        "route {} ({when}): {}",
                        i + 1,
                        what(&r.grant, r.share.as_ref())
                    )
                })
                .collect();
            format!("{}; {}", who.join(", "), routes.join("; "))
        };
        if !self.products.is_empty() {
            text.push_str(&format!(" (products {})", self.products.join(" ")));
        }
        text
    }

    /// Whether the subject is of `job`'s instance and project.
    fn of_project(&self, job: &DirJob) -> bool {
        self.gitlab == job.gitlab
            && match &self.project {
                ProjectSel::Id(id) => *id == job.project_id,
                ProjectSel::Path(glob) => glob_match(glob, &job.project_path),
            }
    }

    /// If this subject or any route filters by source, skip jobs with an unknown source.
    /// Otherwise a schedule could fall through to a route meant for pushes.
    pub fn matches(&self, job: &DirJob) -> bool {
        self.of_project(job)
            && self.selectors().matches(job)
            && (job.pipeline_source.is_some() || !self.selects_source())
    }

    /// Use the subject's grants or those of the first matching route.
    /// Return `None` if the subject doesn't match or none of its routes match.
    pub fn applied(&self, job: &DirJob) -> Option<Applied<'_>> {
        if !self.matches(job) {
            return None;
        }
        if self.route.is_empty() {
            return Some(Applied {
                route: None,
                grant: &self.grant,
            });
        }
        let i = self.route.iter().position(|r| r.selectors().matches(job))?;
        Some(Applied {
            route: Some(i),
            grant: &self.route[i].grant,
        })
    }

    /// Each share rule with its target branch globs and effective `protected` setting.
    fn share_rules(&self) -> Vec<(&ShareRule, &[String], Option<bool>)> {
        let mut rules: Vec<(&ShareRule, &[String], Option<bool>)> = Vec::new();
        if let Some(rule) = &self.share {
            rules.push((rule, &self.refs, self.protected));
        }
        for r in &self.route {
            if let Some(rule) = &r.share {
                let refs = if r.refs.is_empty() {
                    &self.refs
                } else {
                    &r.refs
                };
                rules.push((rule, refs, r.protected.or(self.protected)));
            }
        }
        rules
    }
}

/// Return distinct grants in subject order, skipping invalid expansions. Stop one past
/// [`MAX_DIR_GRANTS`] so callers can detect overflow.
pub fn resolve(subjects: &[DirSubject], job: &DirJob) -> Vec<DirGrant> {
    let mut out: Vec<DirGrant> = Vec::new();
    let branch = (job.ref_type == Some(RefType::Branch) && !job.git_ref.is_empty())
        .then_some(job.git_ref.as_str());
    for subject in subjects {
        let Some(applied) = subject.applied(job) else {
            continue;
        };
        for rule in applied.grant {
            let mut trust = rule.trust.clone();
            trust.sort();
            trust.dedup();
            let products: Vec<Option<&str>> = if rule.dir.contains("{product}") {
                subject.products.iter().map(|p| Some(p.as_str())).collect()
            } else {
                vec![None]
            };
            for product in products {
                let Some((dir, owned)) = fill(&rule.dir, product, branch) else {
                    continue;
                };
                let grant = DirGrant {
                    dir,
                    owned,
                    via: None,
                    trust: trust.clone(),
                };
                if grant.publishable() && !out.contains(&grant) {
                    out.push(grant);
                    if out.len() > MAX_DIR_GRANTS {
                        return out;
                    }
                }
            }
        }
    }
    out
}

/// Collect the branches `job` can share with under the share rules for its project.
/// If the subject or route sets `protected`, the source branch must match that setting.
/// The registry compares the two branches' protection when the target pipeline tries to
/// receive the files. A rule with `protection = "any"` exempts its targets from this check
/// ([`Shares::any_protection`]). Return `Err` for names the token cannot encode or more than
/// [`MAX_SHARE_REFS`] branches.
pub fn shares(subjects: &[DirSubject], job: &DirJob) -> Result<Option<Shares>, String> {
    if job.ref_type != Some(RefType::Branch) || job.git_ref.is_empty() || job.git_ref.contains('*')
    {
        return Ok(None);
    }
    let mut out = Shares::default();
    // Check every share rule regardless of the issuer's own route.
    for subject in subjects.iter().filter(|s| s.of_project(job)) {
        for (rule, refs, protected) in subject.share_rules() {
            if !glob_match(&rule.issuer, &job.job_name)
                || protected.is_some_and(|p| p != job.protected)
            {
                continue;
            }
            for target in rule.targets(refs, &job.git_ref) {
                // A route only narrows its subject: the branch must match the subject's refs too.
                let within = subject.refs.is_empty()
                    || (subject.refs.iter()).any(|g| glob_match(g, &target));
                if !within {
                    continue;
                }
                if rule.protection == Protection::Any && !out.any_protection.contains(&target) {
                    out.any_protection.push(target.clone());
                }
                if !out.to.contains(&target) {
                    out.to.push(target);
                }
            }
        }
    }
    match out.to.len() {
        0 => return Ok(None),
        n if n > MAX_SHARE_REFS => {
            return Err(format!(
                "the hub's share rules let it share with {n} branches, but a token can list at \
                 most {MAX_SHARE_REFS}"
            ));
        }
        _ => {}
    }
    if !out.well_formed() {
        return Err(format!(
            "the hub's share rules let it share with a branch whose name is longer than \
             {MAX_DIR_LEN} bytes or contains a control character"
        ));
    }
    Ok(Some(out))
}

/// Expand each placeholder once. Also return how many path components lead through the
/// last one a ref placeholder supplied, if any. Return `None` for missing values or
/// branches containing `*`, which would grant wildcard access.
fn fill(
    template: &str,
    product: Option<&str>,
    branch: Option<&str>,
) -> Option<(String, Option<u8>)> {
    let (root, names, whole) = split_template(template);
    let mut dir = String::from(if root == "{product}" { product? } else { root });
    dir.push(':');
    let mut owned = None;
    let mut count = 0usize;
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            dir.push('/');
        }
        let value = match *name {
            "{product}" => product?.to_string(),
            "{branch}" | "{ref_}" => {
                let branch = branch.filter(|b| !b.contains('*'))?;
                if *name == "{branch}" {
                    branch.to_string()
                } else {
                    branch.replace('/', "_")
                }
            }
            literal => literal.to_string(),
        };
        count += value.split('/').count();
        if REF_PLACEHOLDERS.contains(name) {
            owned = Some(u8::try_from(count).ok()?);
        }
        dir.push_str(&value);
    }
    if whole {
        dir.push('/');
    }
    Some((dir, owned))
}

/// Show the directory and any trust conditions on the job page. A job placed by a hub before 0.143
/// can have a grant with `via`, which gives nothing.
pub fn dir_text(d: &DirGrant) -> String {
    let mut s = d.dir.clone();
    if d.via.is_some() {
        s.push_str(" via delegation (no longer supported: gives no access)");
    }
    if !d.trust.is_empty() {
        let trust: Vec<&str> = (d.trust.iter())
            .map(|t| match t {
                Trust::Protected => "protected",
                Trust::Promoted => "promoted",
            })
            .collect();
        s.push_str(&format!(" trusting {}", trust.join(" or ")));
    }
    s
}

/// Configuration error for a root in [`RESERVED_ROOTS`].
fn reserved_root(name: &str) -> String {
    format!(
        "{name:?} cannot name a publication root: reserved for source or path types ({})",
        RESERVED_ROOTS.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const GL: &str = "0123456789abcdef0123456789abcdef";

    fn subjects(toml_text: &str) -> Vec<DirSubject> {
        #[derive(Deserialize)]
        struct File {
            subject: Vec<DirSubject>,
        }
        let file: File = toml::from_str(toml_text).unwrap();
        for s in &file.subject {
            s.check().unwrap();
        }
        file.subject
    }

    fn job(git_ref: &str, protected: bool, name: &str) -> DirJob {
        DirJob {
            gitlab: GL.into(),
            project_id: 42,
            project_path: "group/project".into(),
            ref_type: Some(RefType::Branch),
            git_ref: git_ref.into(),
            protected,
            job_name: name.into(),
            pipeline_source: Some("push".into()),
        }
    }

    fn dirs(subjects: &[DirSubject], job: &DirJob) -> Vec<String> {
        resolve(subjects, job).into_iter().map(|d| d.dir).collect()
    }

    fn config() -> Vec<DirSubject> {
        subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = "group/project"
            ref_type = "branch"
            products = ["alpha", "beta"]
            grant = [
              {{ dir = "{{product}}:ci-iso/others/" }},
              {{ dir = "{{product}}:ci-doc/others/{{ref_}}/" }},
              {{ dir = "alpha:dists/*/others/{{ref_}}" }},
            ]

            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            protected = true
            refs = ["main", "release-*"]
            jobs = ["deliver"]
            grant = [{{ dir = "alpha:delivery/{{branch}}/", trust = ["promoted", "protected"] }}]
            "#
        ))
    }

    #[test]
    fn placeholders_fill_from_the_job_and_each_product() {
        let s = config();
        assert_eq!(
            dirs(&s, &job("feature/x", false, "build")),
            [
                "alpha:ci-iso/others/",
                "beta:ci-iso/others/",
                "alpha:ci-doc/others/feature_x/",
                "beta:ci-doc/others/feature_x/",
                "alpha:dists/*/others/feature_x",
            ]
        );
        let granted = resolve(&s, &job("main", true, "deliver"));
        let delivery = granted.last().unwrap();
        assert_eq!(delivery.dir, "alpha:delivery/main/");
        assert_eq!(delivery.trust, [Trust::Protected, Trust::Promoted]);
    }

    /// A layout with one route per kind of pipeline: integration branches publish nothing,
    /// schedules publish to `scheduled/`, named branches to their own directory, and other
    /// branches to `others/`.
    fn routed() -> Vec<DirSubject> {
        subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            products = ["alpha", "beta"]

            [[subject.route]]
            refs = ["mr/**", "integration/**"]

            [[subject.route]]
            source = ["schedule"]
            grant = [{{ dir = "{{product}}:ci-iso/scheduled/" }},
                     {{ dir = "{{product}}:ci-doc/scheduled/{{ref_}}/" }}]

            [[subject.route]]
            refs = ["master", "wab-*"]
            grant = [{{ dir = "{{product}}:ci-iso/{{branch}}/" }}]
            share = {{ from = "integration/{{target}}/*", issuer = "push-commits" }}

            [[subject.route]]
            grant = [{{ dir = "{{product}}:ci-iso/others/" }},
                     {{ dir = "{{product}}:ci-doc/others/{{ref_}}/" }}]
            "#
        ))
    }

    fn sourced(git_ref: &str, protected: bool, name: &str, source: Option<&str>) -> DirJob {
        DirJob {
            pipeline_source: source.map(str::to_string),
            ..job(git_ref, protected, name)
        }
    }

    #[test]
    fn the_first_route_that_selects_a_job_decides_what_it_gets() {
        let s = routed();
        let push = |git_ref: &str, protected: bool| {
            dirs(&s, &sourced(git_ref, protected, "build-iso", Some("push")))
        };
        assert_eq!(
            push("master", true),
            ["alpha:ci-iso/master/", "beta:ci-iso/master/"]
        );
        // A named branch need not be protected to publish in its own directory.
        assert_eq!(
            push("wab-1", false),
            ["alpha:ci-iso/wab-1/", "beta:ci-iso/wab-1/"]
        );
        // Other branches fall through to the last route, and only there.
        assert_eq!(
            push("feature/x", false),
            [
                "alpha:ci-iso/others/",
                "beta:ci-iso/others/",
                "alpha:ci-doc/others/feature_x/",
                "beta:ci-doc/others/feature_x/",
            ]
        );
        // Integration and merge request branches publish nothing, not even under others/.
        assert!(push("integration/master/topic", false).is_empty());
        assert!(push("mr/topic", false).is_empty());
        // A schedule on master takes the scheduled route, not master's.
        let scheduled = dirs(&s, &sourced("master", true, "build-iso", Some("schedule")));
        assert_eq!(
            scheduled,
            [
                "alpha:ci-iso/scheduled/",
                "beta:ci-iso/scheduled/",
                "alpha:ci-doc/scheduled/master/",
                "beta:ci-doc/scheduled/master/",
            ]
        );
        // An unknown source skips the whole subject, including the fallback route.
        assert!(dirs(&s, &sourced("master", true, "build-iso", None)).is_empty());
        assert!(
            s[0].applied(&sourced("master", true, "build-iso", None))
                .is_none()
        );
        assert_eq!(
            s[0].applied(&sourced("feature", false, "x", Some("push")))
                .and_then(|a| a.route),
            Some(3)
        );
    }

    /// A route's share rule reaches only branches that both the route's and the subject's refs
    /// match.
    #[test]
    fn a_route_s_share_rule_stays_within_its_subject() {
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = "group/project"
            ref_type = "branch"
            protected = true
            refs = ["release-*"]
            [[subject.route]]
            refs = ["main", "release-1"]
            share = {{ from = "topic", issuer = "push-commits" }}
            "#
        ));
        let issued = shares(&s, &job("topic", true, "push-commits")).unwrap();
        assert_eq!(issued.unwrap().to, ["release-1"]);
    }

    #[test]
    fn a_route_s_share_rule_names_issuers_on_any_route() {
        let s = routed();
        let shares_of = |git_ref: &str, protected: bool, name: &str| {
            shares(&s, &sourced(git_ref, protected, name, Some("push"))).unwrap()
        };
        // The issuer's own route grants nothing, yet it shares with its target.
        let issued = shares_of("integration/master/topic", false, "push-commits");
        assert_eq!(issued.unwrap().to, ["master"]);
        assert!(shares_of("integration/master/topic", false, "build-iso").is_none());
        assert!(shares_of("master", true, "build-iso").is_none());
    }

    #[test]
    fn routes_are_checked() {
        let check = |routes: &str| {
            #[derive(Deserialize)]
            struct File {
                subject: Vec<DirSubject>,
            }
            let text = format!(
                "[[subject]]\ngitlab = \"{GL}\"\nproject = 42\nref_type = \"branch\"\n{routes}"
            );
            let file: File = toml::from_str(&text).map_err(|e| e.to_string())?;
            file.subject[0].check()
        };
        check("[[subject.route]]\nrefs = [\"a\"]\n[[subject.route]]\ngrant = []\n").unwrap();
        for (bad, why) in [
            (
                "grant = [{ dir = \"alpha:x/\" }]\n[[subject.route]]\nrefs = [\"a\"]\n",
                "move them into a route",
            ),
            (
                "[[subject.route]]\ngrant = []\n[[subject.route]]\nrefs = [\"a\"]\n",
                "never apply",
            ),
            (
                "[[subject.route]]\nsource = [\"Push\"]\n",
                "pipeline source",
            ),
            (
                "[[subject.route]]\nref_type = \"tag\"\ngrant = [{ dir = \"alpha:{branch}/\" }]\n",
                "contradicts",
            ),
            (
                "[[subject.route]]\nshare = { from = \"i/{target}/*\", issuer = \"p\" }\n",
                "share rule",
            ),
            ("[[subject.route]]\nnope = 1\n", "unknown field"),
        ] {
            let err = check(bad).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
        let many = "[[subject.route]]\nrefs = [\"a\"]\n".repeat(MAX_ROUTES + 1);
        assert!(check(&many).unwrap_err().contains("at most"));
    }

    #[test]
    fn a_routed_subject_reads_on_one_line() {
        let summary = routed()[0].summary();
        assert!(
            summary.contains("route 1 (refs mr/** integration/**): nothing"),
            "{summary}"
        );
        assert!(summary.contains("route 2 (source schedule): "), "{summary}");
        assert!(summary.contains("route 4 (otherwise): "), "{summary}");
    }

    #[test]
    fn named_refs_and_jobs_select_by_name_alone_unless_protected_is_set() {
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            refs = ["master", "wab-*"]
            jobs = ["build iso"]
            grant = [{{ dir = "alpha:ci-iso/{{branch}}/" }}]
            "#
        ));
        assert_eq!(
            dirs(&s, &job("wab-1", false, "build iso")),
            ["alpha:ci-iso/wab-1/"]
        );
        assert_eq!(
            dirs(&s, &job("master", true, "build iso")),
            ["alpha:ci-iso/master/"]
        );
        for other in [
            job("feature", false, "build iso"),
            job("wab-1", false, "test"),
        ] {
            assert!(dirs(&s, &other).is_empty(), "{other:?}");
        }
        // A tag of the same name is not a branch.
        let tag = DirJob {
            ref_type: Some(RefType::Tag),
            ..job("master", true, "build iso")
        };
        assert!(dirs(&s, &tag).is_empty());
    }

    #[test]
    fn protected_restricts_a_subject_to_protected_refs() {
        let s = config();
        let protected = dirs(&s, &job("release-2", true, "deliver"));
        assert!(protected.contains(&"alpha:delivery/release-2/".to_string()));
        for other in [
            job("release-2", false, "deliver"),
            job("release-2", true, "build"),
            job("feature", true, "deliver"),
        ] {
            assert!(
                !dirs(&s, &other).iter().any(|d| d.contains("delivery")),
                "{other:?}"
            );
        }
    }

    #[test]
    fn grants_by_ref_kind_need_the_relay_to_assert_it() {
        let s = config();
        for ref_type in [None, Some(RefType::Tag)] {
            let j = DirJob {
                ref_type,
                ..job("main", true, "deliver")
            };
            assert!(dirs(&s, &j).is_empty(), "{ref_type:?}");
        }
        // Another instance or project gets nothing either.
        let other = DirJob {
            gitlab: "f".repeat(32),
            ..job("main", true, "deliver")
        };
        assert!(dirs(&s, &other).is_empty());
        let other = DirJob {
            project_id: 43,
            project_path: "group/other".into(),
            ..job("main", true, "deliver")
        };
        assert!(dirs(&s, &other).is_empty());
    }

    #[test]
    fn a_filling_that_is_no_dir_is_left_out() {
        let s = config();
        for bad in ["a*b", &"x".repeat(300)] {
            assert_eq!(
                dirs(&s, &job(bad, false, "build")),
                ["alpha:ci-iso/others/", "beta:ci-iso/others/"],
                "{bad}"
            );
        }
        // A branch's `/` nests under {branch}, never escaping it.
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            grant = [{{ dir = "alpha:ci/{{branch}}/" }}]
            "#
        ));
        assert_eq!(dirs(&s, &job("a/b", false, "j")), ["alpha:ci/a/b/"]);
        assert!(dirs(&s, &job("a/../b", false, "j")).is_empty());
        // A top directory the registry cannot store is left out.
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            grant = [{{ dir = "alpha:{{ref_}}/" }}]
            "#
        ));
        assert_eq!(
            dirs(&s, &job("feature/x", false, "j")),
            ["alpha:feature_x/"]
        );
        for bad in ["a b", "caf\u{e9}", "tags", "a+b"] {
            assert!(dirs(&s, &job(bad, false, "j")).is_empty(), "{bad}");
        }
    }

    /// A ref spelling a placeholder is inserted as it is, never expanded again.
    #[test]
    fn a_placeholder_spelled_in_a_ref_is_literal() {
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            products = ["alpha"]
            grant = [
              {{ dir = "alpha:ci/{{branch}}/" }},
              {{ dir = "alpha:doc/{{ref_}}/" }},
            ]
            "#
        ));
        for git_ref in ["topic/{ref_}", "{branch}", "x/{product}"] {
            let got = resolve(&s, &job(git_ref, false, "j"));
            assert_eq!(
                got.iter().map(|g| g.dir.as_str()).collect::<Vec<_>>(),
                [
                    format!("alpha:ci/{git_ref}/"),
                    format!("alpha:doc/{}/", git_ref.replace('/', "_")),
                ],
                "{git_ref}"
            );
        }
    }

    /// Only the ref placeholder confers ownership, even if a literal grants the same path.
    #[test]
    fn a_grant_keeps_the_entry_its_ref_owns() {
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            grant = [
              {{ dir = "alpha:ci/{{branch}}/logs/" }},
              {{ dir = "alpha:ci/a/b/logs/" }},
              {{ dir = "alpha:dists/*/{{ref_}}" }},
            ]
            "#
        ));
        let got = resolve(&s, &job("a/b", false, "j"));
        assert_eq!(got.len(), 3, "{got:?}");
        assert_eq!(got[0].dir, got[1].dir);
        assert_eq!(got[0].owned_entry(), Some("alpha:ci/a/b"));
        assert_eq!(got[1].owned, None);
        assert_eq!(got[2].owned_entry(), Some("alpha:dists/*/a_b"));
    }

    /// Job names hold spaces, so a subject can select a matrix job by its exact name.
    #[test]
    fn a_job_name_glob_may_hold_spaces() {
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            protected = true
            jobs = ["build iso: [amd64]"]
            grant = [{{ dir = "alpha:iso/" }}]
            "#
        ));
        assert_eq!(
            dirs(&s, &job("main", true, "build iso: [amd64]")),
            ["alpha:iso/"]
        );
        assert!(dirs(&s, &job("main", true, "build iso: [arm64]")).is_empty());
        for bad in ["", "a\tb"] {
            assert!(check_job_glob(bad).is_err(), "{bad:?}");
        }
    }

    /// A release job's overlapping rules for all branches and protected branches fit
    /// in one token across four products.
    #[test]
    fn four_products_overlapping_rules_fit_a_token() {
        let products = r#"products = ["alpha", "beta", "gamma", "delta"]"#;
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            {products}
            grant = [
              {{ dir = "{{product}}:ci-iso/others/" }},
              {{ dir = "{{product}}:ci-iso/scheduled/" }},
              {{ dir = "{{product}}:ci-doc/others/{{ref_}}/" }},
              {{ dir = "{{product}}:ci-doc/scheduled/{{ref_}}/" }},
              {{ dir = "{{product}}:ci-sbom/others/{{ref_}}/" }},
              {{ dir = "{{product}}:ci-sbom/scheduled/{{ref_}}/" }},
              {{ dir = "{{product}}:ci-report/others/{{ref_}}/" }},
              {{ dir = "{{product}}:ci-report/scheduled/{{ref_}}/" }},
              {{ dir = "{{product}}:ci-disks/others/{{ref_}}/" }},
              {{ dir = "{{product}}:ci-disks/scheduled/{{ref_}}/" }},
              {{ dir = "alpha:ci-repo/pool/" }},
              {{ dir = "alpha:ci-repo/dists-snapshots/*/others/{{ref_}}/" }},
              {{ dir = "alpha:ci-repo/dists/*/others/{{ref_}}" }},
              {{ dir = "alpha:qa/backups-test/" }},
              {{ dir = "epsilon:ci/" }},
            ]

            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            protected = true
            refs = ["main", "release-*", "team-*"]
            {products}
            grant = [
              {{ dir = "{{product}}:ci-iso/{{branch}}/" }},
              {{ dir = "{{product}}:ci-doc/{{branch}}/" }},
              {{ dir = "{{product}}:ci-sbom/{{branch}}/" }},
              {{ dir = "{{product}}:ci-disks/{{branch}}/" }},
              {{ dir = "{{product}}:ci-report/{{branch}}/" }},
              {{ dir = "alpha:ci-repo/dists-snapshots/*/{{branch}}/" }},
              {{ dir = "alpha:ci-repo/dists/*/{{branch}}" }},
            ]
            "#
        ));
        let branch = format!("team-{}", "x".repeat(40));
        let granted = resolve(&s, &job(&branch, true, "release-deliver"));
        assert_eq!(granted.len(), 4 * 10 + 5 + 4 * 5 + 2);
        assert!(granted.len() <= MAX_DIR_GRANTS);
        let claims = vk_hub_proto::token::Claims {
            share: None,
            images: None,
            kid: "0".repeat(32),
            aud: "1".repeat(32),
            sub: "job:j".into(),
            jti: "2".repeat(32),
            pipeline: Some("gl/1".into()),
            iat: 1,
            exp: 2,
            grants: Vec::new(),
            ci: Some(vk_hub_proto::token::CiClaims {
                gitlab: GL.into(),
                project_id: 42,
                git_ref: branch,
                sha: Some("a".repeat(40)),
                pipeline: 1,
                job_id: 2,
                job_name: "release-deliver".into(),
                ..vk_hub_proto::token::CiClaims::default()
            }),
            dirs: granted,
        };
        assert!(claims.well_formed() && claims.fits());
    }

    #[test]
    fn subjects_are_checked() {
        let base = |extra: &str, grant: &str| {
            format!(
                "[[subject]]\ngitlab = \"{GL}\"\nproject = \"group/project\"\n{extra}\n\
                 grant = [{grant}]\n"
            )
        };
        let check = |text: String| {
            #[derive(Deserialize)]
            struct File {
                subject: Vec<DirSubject>,
            }
            toml::from_str::<File>(&text)
                .map_err(|e| e.to_string())
                .and_then(|f| f.subject[0].check())
        };
        assert!(check(base("", r#"{ dir = "alpha:x/" }"#)).is_ok());
        // Refs and jobs select by name, protected or not.
        assert!(
            check(base(
                "refs = [\"main\"]",
                r#"{ dir = "alpha:ci-iso/main/" }"#
            ))
            .is_ok()
        );
        assert!(
            check(base(
                "ref_type = \"branch\"\nrefs = [\"wab-*\"]",
                r#"{ dir = "alpha:{branch}/" }"#
            ))
            .is_ok()
        );
        assert!(
            check(base(
                "jobs = [\"j\"]\nprotected = false",
                r#"{ dir = "alpha:x/" }"#
            ))
            .is_ok()
        );
        for (extra, grant) in [
            ("", r#"{ dir = "{product}:x/" }"#),
            ("", r#"{ dir = "alpha:{branch}/" }"#),
            ("ref_type = \"tag\"", r#"{ dir = "alpha:{ref_}/" }"#),
            ("ref_type = \"branch\"", r#"{ dir = "alpha:x-{ref_}/" }"#),
            (
                "ref_type = \"branch\"",
                r#"{ dir = "alpha:{branch}/{ref_}/" }"#,
            ),
            ("ref_type = \"branch\"", r#"{ dir = "{branch}:x/" }"#),
            (
                "protected = true\njobs = [\"a\tb\"]",
                r#"{ dir = "alpha:x/" }"#,
            ),
            ("", r#"{ dir = "alpha:{project}/" }"#),
            ("", r#"{ dir = "alpha:../x" }"#),
            ("", r#"{ dir = "Alpha:x" }"#),
            ("", r#"{ dir = "alpha:x", trust = ["anything"] }"#),
            ("", r#"{ dir = "alpha:x", write = true }"#),
            ("products = [\"Bad\"]", r#"{ dir = "{product}:x" }"#),
            // The registry reserves these names for its own layout.
            ("products = [\"blobs\"]", r#"{ dir = "{product}:x" }"#),
            ("", r#"{ dir = "tags:x/" }"#),
            ("", r#"{ dir = "alpha:manifests/" }"#),
            // Reserved prefixes before `:`, literal or supplied by a product.
            ("", r#"{ dir = "space:x/" }"#),
            ("products = [\"export\"]", r#"{ dir = "{product}:x" }"#),
            (
                "products = [\"alpha\", \"file\"]",
                r#"{ dir = "{product}:x" }"#,
            ),
            ("colour = 1", r#"{ dir = "alpha:x" }"#),
        ] {
            assert!(check(base(extra, grant)).is_err(), "{extra} {grant}");
        }
        // The same names are valid below a root, including in `{product}`.
        for (extra, grant) in [
            (
                "products = [\"file\"]",
                r#"{ dir = "reports:qa/{product}/" }"#,
            ),
            ("", r#"{ dir = "alpha:space/export/" }"#),
        ] {
            check(base(extra, grant)).unwrap_or_else(|e| panic!("{extra} {grant}: {e}"));
        }
        assert!(check(base("", "")).is_err(), "no grant");
        // The job itself cannot use a grant with `via`: the configuration is refused.
        for via in ["delegation", "anyone"] {
            let grant = format!(r#"{{ dir = "alpha:x/", via = "{via}" }}"#);
            let refused = check(base("", &grant)).unwrap_err();
            assert!(
                refused.contains("remove this grant")
                    && refused.contains("share --to child --write"),
                "{refused}"
            );
        }
        let bad_id = "[[subject]]\ngitlab = \"gl\"\nproject = 1\ngrant = [{ dir = \"a:b\" }]\n";
        assert!(check(bad_id.to_string()).is_err());
    }

    #[test]
    fn a_job_s_page_names_each_dir() {
        let granted = resolve(&config(), &job("main", true, "deliver"));
        let mut text: Vec<String> = granted[4..].iter().map(dir_text).collect();
        text.push(dir_text(&DirGrant {
            via: Some(vk_hub_proto::token::Via::Delegation),
            ..granted[4].clone()
        }));
        assert_eq!(
            text,
            [
                "alpha:dists/*/others/main",
                "alpha:delivery/main/ trusting protected or promoted",
                "alpha:dists/*/others/main via delegation (no longer supported: gives no access)",
            ]
        );
    }

    fn share_config() -> Vec<DirSubject> {
        subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = "group/project"
            ref_type = "branch"
            refs = ["main", "release-*", "team/*"]
            share = {{ from = "integration/{{target}}/*", issuer = "push-commits" }}
            grant = [{{ dir = "alpha:ci-iso/{{branch}}/", trust = ["promoted"] }}]
            "#
        ))
    }

    /// The issuer job of an integration ref shares with the branch its ref names, and no other
    /// job does.
    #[test]
    fn a_share_rule_names_who_shares_with_which_branch() {
        let s = share_config();
        let of = |git_ref: &str, protected, name: &str| {
            shares(&s, &job(git_ref, protected, name)).unwrap()
        };
        let issue = |targets: &[&str]| {
            Some(Shares {
                to: targets.iter().map(|t| t.to_string()).collect(),
                ..Shares::default()
            })
        };
        assert_eq!(
            of("integration/main/fix", false, "push-commits"),
            issue(&["main"])
        );
        assert_eq!(
            of("integration/release-2/x", false, "push-commits"),
            issue(&["release-2"])
        );
        // A branch holding a `/` is one target, and what follows it one name.
        assert_eq!(
            of("integration/team/a/x", false, "push-commits"),
            issue(&["team/a"])
        );
        for (git_ref, name) in [
            ("integration/main/fix", "build-iso"),
            ("integration/other/fix", "push-commits"),
            ("integration/main", "push-commits"),
            ("integration/main/a/b", "push-commits"),
            ("feature/main/fix", "push-commits"),
            ("main", "push-commits"),
        ] {
            assert_eq!(of(git_ref, false, name), None, "{git_ref} {name}");
        }
        // Not without the relay's word that the ref is a branch, nor in another project.
        for other in [
            DirJob {
                ref_type: None,
                ..job("integration/main/fix", false, "push-commits")
            },
            DirJob {
                project_path: "group/other".into(),
                ..job("integration/main/fix", false, "push-commits")
            },
            DirJob {
                gitlab: "f".repeat(32),
                ..job("integration/main/fix", false, "push-commits")
            },
        ] {
            assert_eq!(shares(&s, &other), Ok(None), "{other:?}");
        }
    }

    /// A share rule uses the subject's or route's `protected` setting to filter source branches.
    /// Without that setting, both protected and unprotected sources qualify.
    #[test]
    fn a_share_rule_s_protected_applies_to_the_source() {
        let rule = r#"share = { from = "integration/{target}/*", issuer = "push" }"#;
        let allowed = |subject: &str, route: Option<&str>| {
            let own = match route {
                Some(route) => format!("[[subject.route]]\n{route}\n{rule}"),
                None => rule.to_string(),
            };
            let s = subjects(&format!(
                "[[subject]]\ngitlab = \"{GL}\"\nproject = 42\nref_type = \"branch\"\n\
                 refs = [\"main\"]\n{subject}\n{own}\n"
            ));
            [true, false].map(|protected| {
                let job = job("integration/main/fix", protected, "push");
                shares(&s, &job).unwrap().is_some()
            })
        };
        for (text, expected) in [
            ("", [true, true]),
            ("protected = true", [true, false]),
            ("protected = false", [false, true]),
        ] {
            assert_eq!(allowed(text, None), expected, "subject: {text}");
            assert_eq!(
                allowed(text, Some("")),
                expected,
                "subject of a route: {text}"
            );
            assert_eq!(allowed("", Some(text)), expected, "route: {text}");
        }
    }

    /// Only targets of a rule with `protection = "any"` can differ in protection from the source.
    /// A stricter rule for the same target does not override the exception.
    #[test]
    fn a_share_rule_lifts_the_condition_on_protection_for_its_targets() {
        let subject = |refs: &str, more: &str| {
            format!(
                "[[subject]]\ngitlab = \"{GL}\"\nproject = 42\nref_type = \"branch\"\nrefs = [{refs}]\n\
                 share = {{ from = \"integration/{{target}}/*\", issuer = \"push\"{more} }}\n"
            )
        };
        let any = ", protection = \"any\"";
        let (all, dev) = (subject("\"**\"", ""), subject("\"dev-*\"", any));
        for text in [format!("{all}{dev}"), format!("{dev}{all}")] {
            let s = subjects(&text);
            for (git_ref, to, lifted) in [
                ("integration/main/x", "main", false),
                ("integration/dev-core/x", "dev-core", true),
            ] {
                let share = shares(&s, &job(git_ref, false, "push")).unwrap().unwrap();
                assert_eq!(share.to, [to]);
                assert_eq!(share.any_protection == [to], lifted, "{git_ref}");
                assert!(share.well_formed());
            }
        }
        // A target must match both the route's `refs` and the subject's `refs`.
        let routed = subjects(&format!(
            "[[subject]]\ngitlab = \"{GL}\"\nproject = 42\nref_type = \"branch\"\n\
             refs = [\"dev-*\"]\n[[subject.route]]\nrefs = [\"dev-a*\", \"main\"]\n\
             share = {{ from = \"integration/{{target}}/*\", issuer = \"push\"{any} }}\n"
        ));
        for (branch, expected) in [("dev-a1", true), ("dev-b1", false), ("main", false)] {
            let job = job(&format!("integration/{branch}/x"), false, "push");
            let share = shares(&routed, &job).unwrap();
            assert_eq!(
                share.is_some_and(|s| s.any_protection == [branch]),
                expected,
                "{branch}"
            );
        }
        let same = subject("\"**\"", ", protection = \"same\"");
        assert_eq!(subjects(&same), subjects(&all));
        assert!(subjects(&dev)[0].summary().contains("only one of the two"));
        // `protection = "any"` conflicts with `protected` on the subject or route.
        let route = "[[route]]\nrefs = [\"main\"]\nshare = { from = \"i/{target}/*\", \
                     issuer = \"p\", protection = \"any\" }\n";
        let head = "gitlab = \"0123456789abcdef0123456789abcdef\"\nproject = 42\n\
                    ref_type = \"branch\"\nprotected = true\n";
        for text in [
            dev.replace("[[subject]]\n", "protected = true\n"),
            format!("{head}{route}"),
        ] {
            let subject: DirSubject = toml::from_str(&text).unwrap();
            let why = subject.check().unwrap_err();
            assert!(why.contains("cannot be used where `protected`"), "{why}");
        }
    }

    #[test]
    fn a_share_rule_without_a_target_is_for_the_branches_named() {
        let s = subjects(&format!(
            r#"
            [[subject]]
            gitlab = "{GL}"
            project = 42
            ref_type = "branch"
            refs = ["main", "release-*", "stable"]
            share = {{ from = "staging/**", issuer = "push" }}
            "#
        ));
        assert!(resolve(&s, &job("main", true, "publish")).is_empty());
        let of = |git_ref: &str, protected, name: &str| {
            shares(&s, &job(git_ref, protected, name)).unwrap()
        };
        // `refs` names `main` and `stable` in full. No branch is taken from the glob `release-*`.
        assert_eq!(
            of("staging/a/b", false, "push").unwrap().to,
            ["main", "stable"]
        );
    }

    /// If the rules let a job share with more branches than a token can list, the error says so.
    #[test]
    fn the_branches_a_job_shares_with_are_bounded() {
        let names = |n: usize| -> String {
            let names: Vec<String> = (0..n).map(|i| format!("\"b{i}\"")).collect();
            names.join(", ")
        };
        let wide = |n| {
            subjects(&format!(
                r#"
                [[subject]]
                gitlab = "{GL}"
                project = 42
                ref_type = "branch"
                refs = [{}]
                share = {{ from = "staging/*", issuer = "push" }}
                "#,
                names(n)
            ))
        };
        let issued = |n| shares(&wide(n), &job("staging/x", false, "push"));
        assert_eq!(issued(MAX_SHARE_REFS).unwrap().unwrap().to.len(), 8);
        let why = issued(MAX_SHARE_REFS + 1).unwrap_err();
        assert!(why.contains("branches") && why.contains("9"), "{why}");
    }

    #[test]
    fn a_share_rule_is_for_named_branches() {
        let rule = r#"share = { from = "integration/{target}/*", issuer = "push" }"#;
        let check = |head: &str, rule: &str| {
            #[derive(Deserialize)]
            struct File {
                subject: Vec<DirSubject>,
            }
            let text = format!("[[subject]]\ngitlab = \"{GL}\"\nproject = 42\n{head}\n{rule}\n");
            let file: File = toml::from_str(&text).map_err(|e| e.to_string())?;
            file.subject[0].check()
        };
        let head = "ref_type = \"branch\"\nrefs = [\"main\"]";
        for protected in ["", "\nprotected = true", "\nprotected = false"] {
            check(&format!("{head}{protected}"), rule).unwrap();
        }
        for bad in [
            "ref_type = \"branch\"\nprotected = true",
            "ref_type = \"tag\"\nprotected = true\nrefs = [\"main\"]",
            "protected = true\nrefs = [\"main\"]",
        ] {
            assert!(check(bad, rule).is_err(), "{bad}");
        }
        for bad in [
            r#"share = { from = "*/{target}/*", issuer = "push" }"#,
            r#"share = { from = "a/{target}/{target}", issuer = "push" }"#,
            r#"share = { from = "a/{branch}", issuer = "push" }"#,
            r#"share = { from = "", issuer = "push" }"#,
            r#"share = { from = "a/*", issuer = "" }"#,
            r#"share = { from = "a/*" }"#,
            r#"share = { from = "a/*", issuer = "push", more = 1 }"#,
        ] {
            assert!(check(head, bad).is_err(), "{bad}");
        }
        assert!(check(head, "").is_err(), "neither a grant nor a rule");
    }
}
