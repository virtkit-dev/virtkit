//! Directory grants: which publication-root directories a placed job may write, from the hub
//! config's `[[subject]]` tables.
//!
//! A subject matches an enrollment ID and a project ID or path glob. Ref and job name globs
//! require `protected = true`. `{product}` expands once per configured product. `{branch}`
//! preserves the branch name and `{ref_}` replaces `/` with `_`. Both require a relay-confirmed
//! branch, and a template holds at most one of them: the entry it resolves to is the one the
//! job's ref owns ([`DirGrant::owned`]). A placeholder stands for a whole root or entry name,
//! and is expanded once, from the template, its value taken literally. An expansion naming a
//! root or top directory the registry cannot store ([`DirGrant::publishable`]) grants nothing.

use serde::Deserialize;
use vk_hub_proto::job::{CiJob, RefType};
use vk_hub_proto::token::{
    DirGrant, MAX_DIR_GRANTS, MAX_DIR_LEN, RESERVED_ROOTS, Trust, Via, valid_root_name,
};

use crate::subject::{check_glob, glob_match};

/// The most `[[subject]]` tables the config may hold.
pub const MAX_SUBJECTS: usize = 256;

/// A `[[subject]]` table, as written.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirSubject {
    /// Enrollment ID from `vk-hub gitlabs list`. Reusing an instance name gives a new ID.
    pub gitlab: String,
    pub project: ProjectSel,
    #[serde(default)]
    pub ref_type: Option<RefType>,
    #[serde(default)]
    pub protected: Option<bool>,
    /// Ref globs, one of which the job's ref must match; empty for any.
    #[serde(default)]
    pub refs: Vec<String>,
    /// Job name globs, one of which the job's name must match; empty for any.
    #[serde(default)]
    pub jobs: Vec<String>,
    /// What `{product}` takes, each in turn.
    #[serde(default)]
    pub products: Vec<String>,
    pub grant: Vec<DirRule>,
}

/// The project a [`DirSubject`] selects: a path glob, or an ID.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ProjectSel {
    Id(u64),
    Path(String),
}

/// One of a [`DirSubject`]'s grants, its `dir` a template.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirRule {
    pub dir: String,
    #[serde(default)]
    pub via: Option<Via>,
    #[serde(default)]
    pub trust: Vec<Trust>,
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
        for glob in &self.refs {
            check_glob(glob)?;
        }
        for glob in &self.jobs {
            check_job_glob(glob)?;
        }
        if (!self.refs.is_empty() || !self.jobs.is_empty()) && self.protected != Some(true) {
            return Err(
                "a subject selecting refs or jobs by name must also say protected = true: \
                 anyone who can push can name a branch or a job anything"
                    .to_string(),
            );
        }
        if let Some(p) = self.products.iter().find(|p| !valid_root_name(p)) {
            return Err(format!(
                "product {p:?}: a root's name, lowercase letters and digits joined by '.', \
                 '_' or '-', not tags, manifests or blobs"
            ));
        }
        if self.grant.is_empty() {
            return Err("a subject grants at least one dir".to_string());
        }
        if self.grant.len() > MAX_DIR_GRANTS {
            return Err(format!("a subject grants at most {MAX_DIR_GRANTS} dirs"));
        }
        for rule in &self.grant {
            self.check_rule(rule)?;
        }
        Ok(())
    }

    fn check_rule(&self, rule: &DirRule) -> Result<(), String> {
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
        if (dir.contains("{branch}") || dir.contains("{ref_}"))
            && self.ref_type != Some(RefType::Branch)
        {
            return Err(format!(
                "dir {dir:?}: {{branch}} and {{ref_}} need the subject's ref_type = \"branch\""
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
            via: rule.via,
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

    /// Whether the subject selects `job`.
    pub fn matches(&self, job: &DirJob) -> bool {
        let project = match &self.project {
            ProjectSel::Id(id) => *id == job.project_id,
            ProjectSel::Path(glob) => glob_match(glob, &job.project_path),
        };
        let any = |globs: &[String], text: &str| {
            globs.is_empty() || globs.iter().any(|g| glob_match(g, text))
        };
        self.gitlab == job.gitlab
            && project
            && self.ref_type.is_none_or(|t| job.ref_type == Some(t))
            && self.protected.is_none_or(|p| p == job.protected)
            && any(&self.refs, &job.git_ref)
            && any(&self.jobs, &job.job_name)
    }
}

/// Return distinct grants in configuration order, skipping invalid expansions.
pub fn resolve(subjects: &[DirSubject], job: &DirJob) -> Vec<DirGrant> {
    let mut out: Vec<DirGrant> = Vec::new();
    let branch = (job.ref_type == Some(RefType::Branch) && !job.git_ref.is_empty())
        .then_some(job.git_ref.as_str());
    for subject in subjects.iter().filter(|s| s.matches(job)) {
        for rule in &subject.grant {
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
                    via: rule.via,
                    trust: trust.clone(),
                };
                if grant.publishable() && !out.contains(&grant) {
                    out.push(grant);
                }
            }
        }
    }
    out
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

/// Show the directory and any delegation or trust conditions on the job page.
pub fn dir_text(d: &DirGrant) -> String {
    let mut s = d.dir.clone();
    if let Some(Via::Delegation) = d.via {
        s.push_str(" via delegation");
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
              {{ dir = "alpha:dists/*/others/{{ref_}}", via = "delegation" }},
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
        assert_eq!(granted[4].via, Some(Via::Delegation));
    }

    #[test]
    fn named_refs_and_jobs_select_only_protected_jobs() {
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
              {{ dir = "{{product}}:ci-report/others/{{ref_}}/", via = "delegation" }},
              {{ dir = "{{product}}:ci-report/scheduled/{{ref_}}/", via = "delegation" }},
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
              {{ dir = "{{product}}:ci-report/{{branch}}/", via = "delegation" }},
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
        for (extra, grant) in [
            ("refs = [\"main\"]", r#"{ dir = "alpha:x/" }"#),
            (
                "jobs = [\"j\"]\nprotected = false",
                r#"{ dir = "alpha:x/" }"#,
            ),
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
            ("", r#"{ dir = "alpha:x", via = "anyone" }"#),
            ("", r#"{ dir = "alpha:x", trust = ["anything"] }"#),
            ("", r#"{ dir = "alpha:x", write = true }"#),
            ("products = [\"Bad\"]", r#"{ dir = "{product}:x" }"#),
            // The registry reserves these names for its own layout.
            ("products = [\"blobs\"]", r#"{ dir = "{product}:x" }"#),
            ("", r#"{ dir = "tags:x/" }"#),
            ("", r#"{ dir = "alpha:manifests/" }"#),
            // Reserved prefixes before `:`, literal or supplied by a product.
            ("", r#"{ dir = "space:x/" }"#),
            ("", r#"{ dir = "delegated:x/" }"#),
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
        let bad_id = "[[subject]]\ngitlab = \"gl\"\nproject = 1\ngrant = [{ dir = \"a:b\" }]\n";
        assert!(check(bad_id.to_string()).is_err());
    }

    #[test]
    fn a_job_s_page_names_each_dir() {
        let granted = resolve(&config(), &job("main", true, "deliver"));
        let text: Vec<String> = granted[4..].iter().map(dir_text).collect();
        assert_eq!(
            text,
            [
                "alpha:dists/*/others/main via delegation",
                "alpha:delivery/main/ trusting protected or promoted"
            ]
        );
    }
}
