//! CLI and UI operations to manage stored subjects ([`crate::store::SubjectRow`]) and explain
//! a job's grants under both configured and stored subjects.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{DirGrant, MAX_DIR_GRANTS, Shares};

use crate::dirs::{DirJob, DirSubject};
use crate::server::Hub;
use crate::store::{Db, SubjectRow};

/// Subjects in `vk-hub subjects list` order.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Subjects {
    /// The stored subjects' generation.
    pub generation: u64,
    /// Placement applies `[[subject]]` tables from `hub.toml` in file order first.
    pub config: Vec<DirSubject>,
    /// Stored subjects follow in name order.
    pub stored: Vec<SubjectRow>,
}

/// Label a configured subject `hub.toml #<n>`, counting from 1.
pub fn config_label(index: usize) -> String {
    format!("hub.toml #{}", index + 1)
}

impl Subjects {
    /// Pair each subject with its label in placement order. Stored subjects use their names.
    pub fn labeled(&self) -> Vec<(String, &DirSubject)> {
        let config = (self.config.iter().enumerate()).map(|(i, s)| (config_label(i), s));
        let stored = (self.stored.iter()).map(|r| (r.name.clone(), &r.subject));
        config.chain(stored).collect()
    }
}

/// A hypothetical job for `vk-hub subjects explain`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Probe {
    /// The hub's name for the GitLab instance bound to the job's relay.
    pub gitlab: String,
    #[serde(default)]
    pub project_id: u64,
    #[serde(default)]
    pub project_path: String,
    /// Ref type reported by the relay, or `None` if unknown.
    #[serde(default)]
    pub ref_type: Option<RefType>,
    #[serde(default)]
    pub git_ref: String,
    #[serde(default)]
    pub protected: bool,
    #[serde(default)]
    pub job_name: String,
    /// The pipeline's source (`push`, `schedule`, ...), or `None` if unknown.
    #[serde(default)]
    pub source: Option<String>,
}

/// The longest ref or job name a token carries.
const MAX_NAME: usize = vk_hub_proto::token::MAX_DIR_LEN;

impl Probe {
    /// Require a project path or ID. Check any supplied path against the hub's GitLab
    /// path rules and validate the ref and job name against token limits.
    pub fn check(&self) -> Result<(), String> {
        if self.project_id == 0 && self.project_path.is_empty() {
            return Err("a job names its project, by path or ID".to_string());
        }
        if !self.project_path.is_empty() && !crate::store::valid_project_path(&self.project_path) {
            return Err(format!(
                "project {:?}: not a GitLab project's path",
                self.project_path
            ));
        }
        for (what, text) in [("ref", &self.git_ref), ("job name", &self.job_name)] {
            if text.is_empty() || text.len() > MAX_NAME || text.chars().any(char::is_control) {
                return Err(format!(
                    "a job's {what} is 1 to {MAX_NAME} bytes of printable characters"
                ));
            }
        }
        if let Some(s) = &self.source
            && !vk_hub_proto::job::valid_pipeline_source(s)
        {
            return Err(format!(
                "source {s:?}: a GitLab pipeline source such as push, schedule, web or api"
            ));
        }
        Ok(())
    }
}

/// Does a sample token with placeholder identity fields, `dirs`, `share` and no other
/// grants exceed the size limit? Placement checks the actual claims.
fn too_large(job: &DirJob, dirs: &[DirGrant], share: Option<&Shares>) -> bool {
    let id = "0".repeat(32);
    let claims = vk_hub_proto::token::Claims {
        images: None,
        kid: id.clone(),
        aud: id.clone(),
        sub: format!("job:{id}"),
        jti: id.clone(),
        pipeline: Some(format!("{}/1", job.gitlab)),
        iat: 0,
        exp: 1,
        grants: Vec::new(),
        ci: Some(vk_hub_proto::token::CiClaims {
            gitlab: job.gitlab.clone(),
            project_id: job.project_id.max(1),
            ref_type: job.ref_type,
            git_ref: job.git_ref.clone(),
            sha: Some("0".repeat(40)),
            before_sha: None,
            protected: job.protected,
            pipeline: 1,
            source: job.pipeline_source.clone(),
            job_id: 1,
            job_name: job.job_name.clone(),
        }),
        dirs: dirs.to_vec(),
        share: share.cloned(),
    };
    !claims.fits()
}

/// One subject that selects the probed job, or names it in a share rule.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Matched {
    pub label: String,
    /// One-based index of the first matching route, or `None` if no route applies.
    #[serde(default)]
    pub route: Option<usize>,
    /// What the subject alone grants the job.
    pub grants: Vec<DirGrant>,
    /// The branches this subject alone lets the job share files with.
    #[serde(default)]
    pub share: Option<Shares>,
    /// Why no grant expands for this job or why its share rule fails.
    #[serde(default)]
    pub note: Option<String>,
}

/// What the probed job is granted, and the branches it may share files with: by each subject,
/// and by all subjects together.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Explained {
    /// Stored subject generation used for this report.
    pub generation: u64,
    pub matched: Vec<Matched>,
    /// Distinct grants in subject order, including the first excess grant on overflow.
    pub dirs: Vec<DirGrant>,
    #[serde(default)]
    pub share: Option<Shares>,
    /// Directories several subjects grant, with those subjects in the order tried. The
    /// registry decides among a job's grants by the entry each owns and its trust.
    #[serde(default)]
    pub overlaps: Vec<(String, Vec<String>)>,
    /// The report omitted matching subjects or cut a subject's grant list.
    #[serde(default)]
    pub truncated: bool,
    /// A share rule's error, too many grants or an oversized sample token.
    #[serde(default)]
    pub error: Option<String>,
}

/// Parse and validate one `[[subject]]` table or its bare keys for `vk-hub subjects set`.
pub fn parse(text: &str) -> Result<DirSubject> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        subject: Vec<DirSubject>,
    }
    let subject = match toml::from_str::<File>(text) {
        Ok(File { subject }) => match <[DirSubject; 1]>::try_from(subject) {
            Ok([one]) => one,
            Err(all) => bail!("expected one [[subject]] table, found {}", all.len()),
        },
        Err(table) => toml::from_str::<DirSubject>(text).map_err(|keys| {
            let tables = toml::from_str::<toml::Table>(text);
            let e = match tables.is_ok_and(|t| t.contains_key("subject")) {
                true => table,
                false => keys,
            };
            anyhow::anyhow!("not a [[subject]] table: {e}")
        })?,
    };
    if let Err(why) = crate::store::check_stored_subject(&subject) {
        bail!("{why}");
    }
    Ok(subject)
}

/// Format one `[[subject]]` table for `vk-hub subjects show`. Stored subjects round-trip
/// through [`parse`].
pub fn to_toml(subject: &DirSubject) -> Result<String> {
    #[derive(Serialize)]
    struct File<'a> {
        subject: [&'a DirSubject; 1],
    }
    Ok(toml::to_string(&File { subject: [subject] })?)
}

/// List configured subjects and a single snapshot of stored subjects.
pub fn list(db: &Db) -> Result<Subjects> {
    let (generation, stored) = db.stored_dir_subjects()?;
    Ok(Subjects {
        generation,
        config: db.dir_subjects().to_vec(),
        stored,
    })
}

/// Store `subject` under `name` for `actor`. Return the stored row and whether it changed.
pub fn put(
    hub: &Hub,
    actor: &str,
    name: &str,
    subject: &DirSubject,
    expect: Option<u64>,
) -> Result<(SubjectRow, bool)> {
    hub.db
        .put_dir_subject(name, subject, expect, actor, crate::now_secs())
}

/// Remove `name` for `actor` and return whether it existed.
pub fn remove(hub: &Hub, actor: &str, name: &str, expect: Option<u64>) -> Result<bool> {
    hub.db
        .remove_dir_subject(name, expect, actor, crate::now_secs())
}

/// Resolve the probed job's grants, and the branches it may share files with, against the
/// current snapshot.
pub fn explain(db: &Db, probe: &Probe) -> Result<Explained> {
    if let Err(why) = probe.check() {
        bail!("{why}");
    }
    let snap = db.mint_snapshot()?;
    let Some(id) = snap.instance_ids.get(&probe.gitlab) else {
        bail!(
            "no GitLab instance {:?}: `vk-hub gitlabs list` names them",
            probe.gitlab
        );
    };
    let job = DirJob {
        gitlab: id.clone(),
        project_id: probe.project_id,
        project_path: probe.project_path.clone(),
        ref_type: probe.ref_type,
        git_ref: probe.git_ref.clone(),
        protected: probe.protected,
        job_name: probe.job_name.clone(),
        pipeline_source: probe.source.clone(),
    };
    let subjects = Subjects {
        generation: snap.subjects_generation,
        config: db.dir_subjects().to_vec(),
        stored: snap.subjects,
    };
    Ok(explain_in(subjects.generation, &subjects.labeled(), &job))
}

/// Total grant limit for [`Explained::matched`]. The report flags truncation.
const MAX_LISTED: usize = 4 * MAX_DIR_GRANTS;

/// Explain `job` using labeled subjects in placement order.
pub fn explain_in(generation: u64, labeled: &[(String, &DirSubject)], job: &DirJob) -> Explained {
    let mut matched = Vec::new();
    let mut listed = 0usize;
    let mut truncated = false;
    let mut by_dir: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (label, subject) in labeled {
        let one = std::slice::from_ref(*subject);
        let (share, share_error) = match crate::dirs::shares(one, job) {
            Ok(h) => (h, None),
            Err(e) => (None, Some(e)),
        };
        if !subject.matches(job) && share.is_none() && share_error.is_none() {
            continue;
        }
        if listed >= MAX_LISTED {
            truncated = true;
            break;
        }
        let mut grants = crate::dirs::resolve(one, job);
        if grants.len() > MAX_LISTED - listed {
            grants.truncate(MAX_LISTED - listed);
            truncated = true;
        }
        listed += grants.len();
        for g in &grants {
            let sources = by_dir.entry(g.dir.clone()).or_default();
            if !sources.contains(label) {
                sources.push(label.clone());
            }
        }
        let applied = subject.applied(job);
        let note = match share_error {
            Some(e) => Some(e),
            None if subject.matches(job) && !subject.route.is_empty() && applied.is_none() => {
                Some("it selects the job, but none of its routes does".to_string())
            }
            None if grants.is_empty()
                && share.is_none()
                && applied.is_some_and(|a| !a.grant.is_empty()) =>
            {
                Some("it selects the job, but no grant expands to a directory for it".to_string())
            }
            None => None,
        };
        matched.push(Matched {
            label: label.clone(),
            route: applied.and_then(|a| a.route).map(|i| i + 1),
            grants,
            share,
            note,
        });
    }
    let all: Vec<DirSubject> = labeled.iter().map(|(_, s)| (*s).clone()).collect();
    let dirs = crate::dirs::resolve(&all, job);
    let (share, mut error) = match crate::dirs::shares(&all, job) {
        Ok(h) => (h, None),
        Err(e) => (None, Some(e)),
    };
    if dirs.len() > MAX_DIR_GRANTS {
        error = Some(format!(
            "the subjects grant it more than the {MAX_DIR_GRANTS} directories a token carries"
        ));
    } else if error.is_none() && too_large(job, &dirs, share.as_ref()) {
        error = Some(format!(
            "its {} directory grants take a token holding nothing else past {} bytes",
            dirs.len(),
            vk_hub_proto::token::MAX_TOKEN_LEN
        ));
    }
    let overlaps = (by_dir.into_iter())
        .filter(|(_, sources)| sources.len() > 1)
        .collect();
    Explained {
        generation,
        matched,
        dirs,
        share,
        overlaps,
        truncated,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GL: &str = "0123456789abcdef0123456789abcdef";

    fn subject(text: &str) -> DirSubject {
        toml::from_str(&format!("gitlab = \"{GL}\"\nproject = 4242\n{text}")).unwrap()
    }

    fn job(git_ref: &str, protected: bool) -> DirJob {
        DirJob {
            gitlab: GL.into(),
            project_id: 4242,
            project_path: "wab/wab".into(),
            ref_type: Some(RefType::Branch),
            git_ref: git_ref.into(),
            protected,
            job_name: "build iso".into(),
            pipeline_source: Some("push".into()),
        }
    }

    #[test]
    fn a_subject_file_is_one_table_and_shows_as_it_reads() {
        let keys = format!(
            "gitlab = \"{GL}\"\nproject = \"wab/**\"\nref_type = \"branch\"\n\
             protected = true\nrefs = [\"master\"]\n\
             grant = [{{ dir = \"bastion:ci-iso/{{branch}}/\", trust = [\"promoted\"] }}]\n\
             share = {{ from = \"integration/{{target}}/*\", issuer = \"push\" }}\n"
        );
        let subject = parse(&keys).unwrap();
        let table = to_toml(&subject).unwrap();
        assert!(table.starts_with("[[subject]]\n"), "{table}");
        assert_eq!(parse(&table).unwrap(), subject);
        assert_eq!(parse(&format!("[[subject]]\n{keys}")).unwrap(), subject);
        let two = format!("[[subject]]\n{keys}[[subject]]\n{keys}");
        assert!(parse(&two).unwrap_err().to_string().contains("found 2"));
        assert!(parse(&format!("{keys}nope = 1\n")).is_err());
        // Round-trip a project ID, multiple grants and multiple trust levels.
        let ids = format!(
            "gitlab = \"{GL}\"\nproject = 4242\nref_type = \"tag\"\n\
             grant = [{{ dir = \"product:a/\" }}, \
             {{ dir = \"product:b/\", trust = [\"protected\", \"promoted\"] }}]\n"
        );
        let subject = parse(&ids).unwrap();
        assert_eq!(subject.project, crate::dirs::ProjectSel::Id(4242));
        assert_eq!(parse(&to_toml(&subject).unwrap()).unwrap(), subject);
        // A grant with `via` is refused, whether the subject is written as keys or as a table.
        let held = ids.replace("product:a/\"", "product:a/\", via = \"delegation\"");
        for text in [held.clone(), format!("[[subject]]\n{held}")] {
            let refused = format!("{:#}", parse(&text).unwrap_err());
            assert!(refused.contains("share --to child --write"), "{refused}");
        }
        // As in `hub.toml`, a subject-level share rule requires target branches.
        let without_refs = keys.replace("refs = [\"master\"]\n", "");
        assert_ne!(without_refs, keys);
        assert!(parse(&without_refs).is_err());
    }

    #[test]
    fn a_routed_subject_round_trips_and_its_routes_count_toward_the_limits() {
        let keys = format!(
            "gitlab = \"{GL}\"\nproject = 14\nref_type = \"branch\"\n\
             products = [\"bastion\"]\n\
             [[route]]\nrefs = [\"integration/**\"]\n\
             [[route]]\nsource = [\"schedule\"]\n\
             grant = [{{ dir = \"{{product}}:ci-iso/scheduled/\" }}]\n\
             [[route]]\nrefs = [\"master\"]\n\
             grant = [{{ dir = \"{{product}}:ci-iso/{{branch}}/\" }}]\n\
             share = {{ from = \"integration/{{target}}/*\", issuer = \"push\" }}\n\
             [[route]]\ngrant = [{{ dir = \"{{product}}:ci-iso/others/\" }}]\n"
        );
        let subject = parse(&keys).unwrap();
        assert_eq!(subject.route.len(), 4);
        assert!(subject.route[0].grant.is_empty());
        let table = to_toml(&subject).unwrap();
        assert_eq!(parse(&table).unwrap(), subject, "{table}");
        // MAX_SELECTORS applies to each stored route's selector lists too.
        let refs: Vec<String> = (0..=crate::dirs::MAX_SELECTORS)
            .map(|i| format!("\"r{i}\""))
            .collect();
        let many = keys.replacen(
            "refs = [\"master\"]",
            &format!("refs = [{}]", refs.join(", ")),
            1,
        );
        assert!(
            parse(&many)
                .unwrap_err()
                .to_string()
                .contains("refs: at most")
        );
    }

    #[test]
    fn explain_shows_each_subject_its_grants_and_their_overlaps() {
        let release = subject(
            "ref_type = \"branch\"\nprotected = true\nrefs = [\"master\", \"wab-*\"]\n\
             grant = [{ dir = \"bastion:ci-iso/{branch}/\" }]\n",
        );
        let others = subject(
            "ref_type = \"branch\"\ngrant = [{ dir = \"bastion:ci-iso/others/\" }, \
             { dir = \"bastion:ci-iso/{branch}/\" }]\n",
        );
        let tags = subject("ref_type = \"tag\"\ngrant = [{ dir = \"bastion:ci-iso/tags/\" }]\n");
        let labeled = vec![
            (config_label(0), &release),
            ("others".to_string(), &others),
            ("tags".to_string(), &tags),
        ];
        let out = explain_in(7, &labeled, &job("wab-12", true));
        let labels: Vec<&str> = out.matched.iter().map(|m| m.label.as_str()).collect();
        assert_eq!(labels, ["hub.toml #1", "others"]);
        let dirs: Vec<&str> = out.dirs.iter().map(|d| d.dir.as_str()).collect();
        assert_eq!(dirs, ["bastion:ci-iso/wab-12/", "bastion:ci-iso/others/"]);
        assert_eq!(
            out.overlaps,
            [(
                "bastion:ci-iso/wab-12/".to_string(),
                vec!["hub.toml #1".to_string(), "others".to_string()]
            )]
        );
        assert_eq!((out.generation, out.error), (7, None));
        // Only the branch expansion owns an entry.
        assert_eq!(out.dirs[0].owned_entry(), Some("bastion:ci-iso/wab-12"));
        assert_eq!(out.dirs[1].owned_entry(), None);
        // The release subject excludes unprotected branches.
        let out = explain_in(7, &labeled, &job("feature/x", false));
        let labels: Vec<&str> = out.matched.iter().map(|m| m.label.as_str()).collect();
        assert_eq!(labels, ["others"]);
        assert!(out.overlaps.is_empty());
    }

    #[test]
    fn explain_notes_a_subject_that_selects_a_job_and_grants_it_nothing() {
        // `{branch}` requires a relay-confirmed branch.
        let branches =
            subject("ref_type = \"branch\"\ngrant = [{ dir = \"bastion:ci-iso/{branch}/\" }]\n");
        let any =
            subject("grant = [{ dir = \"bastion:ci-iso/{product}/\" }]\nproducts = [\"wab\"]\n");
        let labeled = vec![
            ("branches".to_string(), &branches),
            ("any".to_string(), &any),
        ];
        let mut unconfirmed = job("main", false);
        unconfirmed.ref_type = None;
        let out = explain_in(0, &labeled, &unconfirmed);
        let labels: Vec<&str> = out.matched.iter().map(|m| m.label.as_str()).collect();
        assert_eq!(labels, ["any"]);
        let mut star = job("feature/*", false);
        star.ref_type = Some(RefType::Branch);
        let out = explain_in(0, &labeled, &star);
        assert_eq!(out.matched[0].label, "branches");
        assert!(out.matched[0].grants.is_empty());
        assert!(
            out.matched[0]
                .note
                .as_deref()
                .unwrap()
                .contains("no grant expands")
        );
    }

    #[test]
    fn explain_lists_a_bounded_number_of_grants() {
        let wide: DirSubject = subject(&format!(
            "products = {:?}\ngrant = [{{ dir = \"{{product}}:ci/\" }}, \
             {{ dir = \"bastion:{{product}}/\" }}]\n",
            (0..200).map(|n| format!("p{n}")).collect::<Vec<_>>()
        ));
        let labeled: Vec<(String, &DirSubject)> =
            (0..5).map(|n| (format!("s{n}"), &wide)).collect();
        let out = explain_in(0, &labeled, &job("main", false));
        let listed: usize = out.matched.iter().map(|m| m.grants.len()).sum();
        assert!(listed <= MAX_LISTED, "{listed}");
        assert!(out.truncated);
        assert_eq!(out.dirs.len(), MAX_DIR_GRANTS + 1);
        assert!(out.error.as_deref().unwrap().contains("more than the 128"));
    }

    #[test]
    fn explain_says_when_it_cuts_the_last_subject_s_grants() {
        let wide: DirSubject = subject(&format!(
            "products = {:?}\ngrant = [{{ dir = \"bastion:{{product}}/\" }}]\n",
            (0..103).map(|n| format!("p{n}")).collect::<Vec<_>>()
        ));
        let labeled: Vec<(String, &DirSubject)> =
            (0..5).map(|n| (format!("s{n}"), &wide)).collect();
        let out = explain_in(0, &labeled, &job("main", false));
        assert_eq!(out.matched.len(), 5);
        assert_eq!(out.matched[4].grants.len(), MAX_LISTED - 4 * 103);
        assert!(out.truncated);
        assert_eq!((out.dirs.len(), out.error), (103, None));
    }

    #[test]
    fn explain_refuses_grants_no_token_carries() {
        // 120 grants with 251-byte directories fit the count limit but exceed the byte limit.
        let long = format!("{}/", "a".repeat(40)).repeat(6);
        let wide: DirSubject = subject(&format!(
            "products = {:?}\ngrant = [{{ dir = \"{{product}}:{long}\" }}]\n",
            (0..120).map(|n| format!("p{n:03}")).collect::<Vec<_>>()
        ));
        let out = explain_in(0, &[("wide".to_string(), &wide)], &job("main", false));
        assert_eq!(out.dirs.len(), 120);
        assert!(
            out.error.as_deref().unwrap().contains("past 32768 bytes"),
            "{out:?}"
        );
    }

    #[test]
    fn a_probe_is_held_to_what_a_job_can_be() {
        let ok = Probe {
            gitlab: "gl".into(),
            project_path: "wab/wab".into(),
            git_ref: "main".into(),
            job_name: "build iso: [amd64]".into(),
            ..Probe::default()
        };
        ok.check().unwrap();
        for bad in [
            Probe {
                project_path: String::new(),
                ..ok.clone()
            },
            Probe {
                project_path: "wab//x".into(),
                ..ok.clone()
            },
            Probe {
                git_ref: String::new(),
                ..ok.clone()
            },
            Probe {
                git_ref: "r".repeat(MAX_NAME + 1),
                ..ok.clone()
            },
            Probe {
                job_name: "a\nb".into(),
                ..ok.clone()
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
        Probe {
            project_path: String::new(),
            project_id: 7,
            ..ok
        }
        .check()
        .unwrap();
    }
}
