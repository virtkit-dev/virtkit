//! A protected branch's pipeline can publish an integration pipeline's sealed export
//! after the push. The hub sets each job's issuing and redemption rules in [`Handoff`].
//!
//! A ticket ([`super::handles`]) binds the issuing pipeline's export, ref, job and
//! commit to a target branch and push base. A publisher on that protected branch
//! must match the accepted push from that base to that commit. One rule must match
//! both the source ref and the issuing job.
//!
//! A compare-and-swap under the ticket's lock binds it to the first pipeline to
//! redeem it. Its eligible jobs can redeem again across retries and directories.
//! Each published entry records the [`Promotion`] alongside the sealing job.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use vk_hub_proto::job::RefType;
use vk_hub_proto::token::{CiClaims, Handoff, full_commit, real_commit};

use super::dirs::Directory;
use super::exports::{Export, MAX_EXPORT_TTL};
use super::handles::{self, Kind};
use super::objects::{DirOwner, Promotion};
use super::{Artifacts, WriteRefused};

/// The header a job presents a ticket in.
pub const HEADER: &str = "x-vk-handoff";

/// The most live tickets one pipeline holds.
pub const MAX_PER_PIPELINE: usize = 16;

const KIND: Kind = Kind {
    dir: "handoffs",
    prefix: "vkh_",
    longest: MAX_EXPORT_TTL,
};

/// A ticket, as kept. A row holding a field this registry does not know is one a later
/// release wrote, perhaps to restrict it: it is not read as a ticket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    /// The sha256 of its handle.
    key: String,
    /// The ref of the pipeline that issued it, and the job that did.
    #[serde(rename = "ref")]
    git_ref: String,
    job_id: u64,
    job_name: String,
    /// The branch it hands to.
    target: String,
    /// The pipeline's commit, which the push makes the target's head.
    sha: String,
    /// The target's head before the push.
    base: String,
    /// The export handed over, and the digest of its tree.
    export: String,
    tree: String,
    created: u64,
    expires: u64,
    /// Who redeemed it, once someone has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redeemed: Option<Redeemer>,
}

/// The first job to redeem a ticket: its pipeline keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Redeemer {
    pipeline: u64,
    #[serde(rename = "ref")]
    git_ref: String,
    job_id: u64,
    job_name: String,
    at: u64,
}

/// A ticket just issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    /// The handle: a secret, given once.
    pub ticket: String,
    /// The branch it hands to.
    pub target: String,
    pub expires: u64,
}

/// A ticket a job redeemed: the export it hands over, and the promotion to record with what
/// is published from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handed {
    pub export: Export,
    pub promotion: Promotion,
}

/// Why no ticket was issued or redeemed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Malformed.
    Invalid(String),
    /// Not the job's to ask, or to use.
    Denied(String),
    /// The pipeline holds [`MAX_PER_PIPELINE`] already.
    TooMany,
    HandingOver,
}

fn denied<T>(why: impl Into<String>) -> Result<std::result::Result<T, Refused>> {
    Ok(Err(Refused::Denied(why.into())))
}

/// Whether a push can have moved a branch from `base` to `sha`: two commits, not the same.
fn moves(base: &str, sha: &str) -> bool {
    real_commit(base) && real_commit(sha) && base != sha
}

impl Artifacts {
    /// Issue a ticket handing the export `export` of job `ci`'s pipeline to the branch
    /// `target`, one its token's `handoff` part names, or the only one it names when `None`,
    /// for a push starting from the commit `base`. It lasts as long as the export.
    pub fn issue_ticket(
        &self,
        ci: &CiClaims,
        handoff: Option<&Handoff>,
        (export, target, base): (&str, Option<&str>, &str),
        now: u64,
    ) -> Result<std::result::Result<Issued, Refused>> {
        let invalid = |why: String| Ok(Err(Refused::Invalid(why)));
        let targets = handoff.map(|h| h.issue.as_slice()).unwrap_or_default();
        if targets.is_empty() {
            return denied(
                "no handoff rule of the hub names this job as the issuer for its ref: a ticket \
                 is issued by the job a rule names, in a pipeline of a ref it takes handoffs \
                 from",
            );
        }
        let target = match (target, targets) {
            (Some(target), _) if targets.iter().any(|t| t == target) => target,
            (Some(target), _) => {
                return denied(format!(
                    "the hub's handoff rules have this job hand to {targets:?}, not to \
                     {target:?}"
                ));
            }
            (None, [only]) => only.as_str(),
            (None, _) => {
                return invalid(format!(
                    "target: the branch the push moves, one of {targets:?}"
                ));
            }
        };
        let (Some(RefType::Branch), Some(sha)) = (ci.ref_type, ci.sha.as_deref()) else {
            return denied("a ticket is issued by a job of a confirmed branch, at a known commit");
        };
        if !full_commit(base) {
            return invalid("base: the full hash of the commit the push starts from".into());
        }
        if !moves(base, sha) {
            return invalid(
                "base: the commit the target branch is at before the push, which is neither \
                 no commit nor the job's own"
                    .into(),
            );
        }
        let Some(id) = export
            .strip_prefix("export:")
            .filter(|id| super::exports::valid_id(id))
        else {
            return invalid(format!("{export:?}: expected export:<id>"));
        };
        let owner = DirOwner {
            gitlab: ci.gitlab.clone(),
            project_id: ci.project_id,
            pipeline: ci.pipeline,
        };
        let _writing = match self.writing() {
            Ok(w) => w,
            Err(WriteRefused::HandingOver) => return Ok(Err(Refused::HandingOver)),
            Err(e) => return Err(e.into()),
        };
        let (ticket, key) = handles::mint(&KIND, &owner)?;
        let _lock = self.lock_handles(&KIND, &owner)?;
        let found = self
            .export(&export_of(&owner, id))?
            .filter(|e| e.expires > now);
        let Some(found) = found else {
            return denied(format!("export:{id}: no live export of the job's pipeline"));
        };
        if found.sealer.sha.as_deref() != Some(sha) {
            return denied(format!("export:{id} was sealed at another commit"));
        }
        let mut rows = self.read_handles(&KIND, &owner)?;
        rows.retain(|r| handles::expires_of(r) > now);
        if rows.len() >= MAX_PER_PIPELINE {
            return Ok(Err(Refused::TooMany));
        }
        rows.push(serde_json::to_value(Row {
            key,
            git_ref: ci.git_ref.clone(),
            job_id: ci.job_id,
            job_name: ci.job_name.clone(),
            target: target.to_string(),
            sha: sha.to_string(),
            base: base.to_string(),
            export: id.to_string(),
            tree: found.tree.digest.clone(),
            created: now,
            expires: found.expires,
            redeemed: None,
        })?);
        self.write_handles(&KIND, &owner, &rows)?;
        Ok(Ok(Issued {
            ticket,
            target: target.to_string(),
            expires: found.expires,
        }))
    }

    /// Redeem `ticket` for job `ci`, whose token's `handoff` part is `handoff`: the export
    /// it hands over, when the job is one the ticket is for and its pipeline is the first to
    /// redeem it, or the one that did. The redemption is durable before it is answered,
    /// also when an earlier request made it.
    pub fn redeem_ticket(
        &self,
        ticket: &str,
        ci: &CiClaims,
        handoff: Option<&Handoff>,
        now: u64,
    ) -> Result<std::result::Result<Handed, Refused>> {
        let gone = || denied("this handoff ticket is unknown or expired");
        let Some((owner, key)) = handles::parse(&KIND, ticket) else {
            return Ok(Err(Refused::Invalid("not a handoff ticket".into())));
        };
        let Some((_, _, row)) = self.handle_row::<Row>(&KIND, ticket, now)? else {
            return gone();
        };
        if owner.gitlab != ci.gitlab || owner.project_id != ci.project_id {
            return denied("this handoff ticket is another project's");
        }
        if ci.ref_type != Some(RefType::Branch) || !ci.protected {
            return denied("a handoff ticket is redeemed by a job of a protected branch");
        }
        let Some(part) = handoff.filter(|h| !h.redeem.is_empty()) else {
            return denied(
                "no handoff rule of the hub names this job as a publisher for its branch",
            );
        };
        // One rule names the ticket's ref and its issuer, for the job's branch.
        if row.target != ci.git_ref || !part.redeems(&row.git_ref, &row.job_name) {
            return denied(format!(
                "no handoff rule of the hub has this job, of the branch {:?}, redeem a ticket \
                 the job {:?} issued for the branch {:?} from {:?}",
                ci.git_ref, row.job_name, row.target, row.git_ref
            ));
        }
        if ci.sha.as_deref() != Some(&row.sha) {
            return denied("this handoff ticket is for another commit than the job's");
        }
        // The branch moved from the base to the commit: by a push, which alone gives a
        // pipeline a commit before its own.
        let Some(before) = ci.before_sha.as_deref().filter(|b| real_commit(b)) else {
            return denied(
                "a handoff ticket is redeemed by the pipeline a push to the branch started: \
                 the job's pipeline names no commit the branch moved from",
            );
        };
        if before != row.base || !moves(&row.base, &row.sha) {
            return denied(
                "this handoff ticket is for a push from another base than the one the job's \
                 pipeline started from",
            );
        }
        // Persist the winning pipeline before acknowledging redemption, independently
        // of what any job writes.
        let ours = |r: &Redeemer| r.pipeline == ci.pipeline;
        let won = match &row.redeemed {
            Some(r) if !ours(r) => false,
            Some(_) if self.settled(&KIND, &owner, &key) => true,
            _ => {
                let _writing = match self.writing() {
                    Ok(w) => w,
                    Err(WriteRefused::HandingOver) => return Ok(Err(Refused::HandingOver)),
                    Err(e) => return Err(e.into()),
                };
                let _lock = self.lock_handles(&KIND, &owner)?;
                let mut rows = self.read_handles(&KIND, &owner)?;
                let kept = rows.iter_mut().find(|r| handles::key_of(r) == key);
                let current = kept
                    .as_ref()
                    .and_then(|r| serde_json::from_value::<Row>((**r).clone()).ok());
                let (Some(kept), Some(mut current)) = (kept, current) else {
                    return gone();
                };
                let won = match &current.redeemed {
                    // Redeemed by a write that may have failed before its sync.
                    Some(r) => {
                        let won = ours(r);
                        if won {
                            self.settle_handles(&KIND, &owner, true)?;
                        }
                        won
                    }
                    None => {
                        current.redeemed = Some(Redeemer {
                            pipeline: ci.pipeline,
                            git_ref: ci.git_ref.clone(),
                            job_id: ci.job_id,
                            job_name: ci.job_name.clone(),
                            at: now,
                        });
                        *kept = serde_json::to_value(&current)?;
                        self.write_handles(&KIND, &owner, &rows)?;
                        eprintln!(
                            "vk-registry: artifacts: job {} of pipeline {} (project {}, ref \
                             {:?}) redeemed the handoff of export {} by pipeline {} (ref {:?})",
                            ci.job_id,
                            ci.pipeline,
                            ci.project_id,
                            ci.git_ref,
                            row.export,
                            owner.pipeline,
                            row.git_ref
                        );
                        true
                    }
                };
                if won {
                    self.note_settled(&KIND, &owner, &key);
                }
                won
            }
        };
        if !won {
            return denied("another pipeline redeemed this handoff ticket");
        }
        let export = self
            .export(&export_of(&owner, &row.export))?
            .filter(|e| e.expires > now && e.tree.digest == row.tree);
        let Some(export) = export else {
            return gone();
        };
        Ok(Ok(Handed {
            export,
            promotion: Promotion {
                ticket: key,
                source_pipeline: owner.pipeline,
                redeeming_pipeline: ci.pipeline,
            },
        }))
    }

    /// The export `handed` hands over, read again at `now` under the lock a batch publishing
    /// from it holds: the one the ticket was redeemed for, still live. `None` once it expired,
    /// though the ticket was redeemed while it was.
    pub(super) fn handed_export(&self, handed: &Handed, now: u64) -> Result<Option<Export>> {
        let was = &handed.export;
        let found = self.export(&export_of(&was.owner, &was.id))?;
        Ok(found.filter(|e| {
            e.expires > now && e.tree.digest == was.tree.digest && e.owner == was.owner
        }))
    }

    /// Drop the tickets expired at `now`. How many went.
    pub(super) fn sweep_tickets(&self, now: u64) -> Result<usize> {
        self.sweep_handles(&KIND, now)
    }
}

fn export_of(owner: &DirOwner, id: &str) -> Directory {
    Directory::Export {
        gitlab: owner.gitlab.clone(),
        project_id: owner.project_id,
        pipeline: owner.pipeline,
        id: id.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use vk_hub_proto::token::{HandoffFrom, Trust};

    use super::super::batch::tests::{add, content, job, listing, open, sha, spec_at, top};
    use super::super::batch::{Done, Op, Refused as BatchRefused, Writer};
    use super::super::durable::log;
    use super::super::exports::tests::{put, source_of, trusting};
    use super::super::objects::Source;
    use super::*;

    const BASE: &str = "1111111111111111111111111111111111111111";

    /// The issuer job of an integration pipeline, and what the hub's rule lets it do.
    fn source(pipeline: u64) -> (CiClaims, Handoff) {
        let ci = CiClaims {
            job_name: "push-commits".into(),
            ..job(pipeline, "integration/main/fix", false)
        };
        let part = Handoff {
            issue: vec!["main".into()],
            redeem: Vec::new(),
        };
        (ci, part)
    }

    /// A publisher job of the target branch's pipeline after the push, and its part.
    fn target(pipeline: u64) -> (CiClaims, Handoff) {
        let ci = CiClaims {
            job_name: "build-iso".into(),
            before_sha: Some(BASE.into()),
            ..job(pipeline, "main", true)
        };
        (ci, redeems(&[("integration/main/*", "push-commits")]))
    }

    /// The part of a job that redeems the tickets of each `(from, issuer)`.
    fn redeems(rules: &[(&str, &str)]) -> Handoff {
        Handoff {
            issue: Vec::new(),
            redeem: rules
                .iter()
                .map(|(from, issuer)| HandoffFrom {
                    from: from.to_string(),
                    issuer: issuer.to_string(),
                })
                .collect(),
        }
    }

    /// `a`'s store opened again, as by a registry just started.
    fn reopened(a: Artifacts) -> Artifacts {
        let root = a.root().parent().unwrap().to_path_buf();
        drop(a);
        Artifacts::forget_settled();
        Artifacts::open(&spec_at(&root), &root.join("image")).unwrap()
    }

    /// The file holding the tickets of `ci`'s pipeline.
    fn tickets_file(a: &Artifacts, ci: &CiClaims) -> std::path::PathBuf {
        a.root()
            .join("handoffs")
            .join(&ci.gitlab)
            .join(ci.project_id.to_string())
            .join(format!("{}.json", ci.pipeline))
    }

    /// A ticket for an export of `out/` of a new integration pipeline's space.
    fn ticket(a: &Artifacts, pipeline: u64) -> (String, String) {
        let (ci, part) = source(pipeline);
        put(a, &ci, &[("out/a.iso", b"the image"), ("out/doc/x", b"x")]);
        let sealed = a.seal(&ci, "out", None).unwrap().unwrap();
        let export = format!("export:{}", sealed.id);
        let now = vk_peer::now_secs();
        let issued = a.issue_ticket(&ci, Some(&part), (&export, None, BASE), now);
        (issued.unwrap().unwrap().ticket, sealed.id)
    }

    fn publish(
        a: &Artifacts,
        ci: &CiClaims,
        handed: Option<&Handed>,
        (dir, grants): (&str, &[vk_hub_proto::token::DirGrant]),
        ops: &[Op],
    ) -> std::result::Result<Done, BatchRefused> {
        let w = Writer::Job {
            ci,
            grants,
            delegation: None,
            handoff: handed,
        };
        a.apply(&top(dir), "", ops, &w, None).unwrap()
    }

    fn denied<T: std::fmt::Debug>(r: Result<std::result::Result<T, Refused>>) -> String {
        match r.unwrap() {
            Err(Refused::Denied(why)) => why,
            other => panic!("not denied: {other:?}"),
        }
    }

    /// A ticket is issued by the job the hub's rule names, for an export of its own pipeline,
    /// one branch the rule has it hand to, and a base a push can start from.
    #[test]
    fn a_ticket_is_issued_by_the_rule_s_issuer_for_its_own_export() {
        let a = open("handoff-issue");
        let (ci, part) = source(100);
        put(&a, &ci, &[("out/a.iso", b"the image")]);
        let sealed = a.seal(&ci, "out", None).unwrap().unwrap();
        let export = format!("export:{}", sealed.id);
        let now = vk_peer::now_secs();
        let issue = |ci: &CiClaims, part: Option<&Handoff>, export: &str, base: &str, now| {
            a.issue_ticket(ci, part, (export, None, base), now)
        };
        let issued = issue(&ci, Some(&part), &export, BASE, now);
        let issued = issued.unwrap().unwrap();
        assert!(issued.ticket.starts_with("vkh_"));
        assert_eq!(
            (issued.target.as_str(), issued.expires),
            ("main", sealed.expires)
        );
        // Not a job the rule does not name as its issuer, on a ref it takes handoffs from.
        let redeems_only = target(100).1;
        for part in [None, Some(&redeems_only)] {
            let why = denied(issue(&ci, part, &export, BASE, now));
            assert!(why.contains("issuer"), "{why}");
        }
        // Not another pipeline's export, nor one that is gone.
        let (other, _) = source(101);
        let why = denied(issue(&other, Some(&part), &export, BASE, now));
        assert!(why.contains("no live export"), "{why}");
        let later = sealed.expires;
        denied(issue(&ci, Some(&part), &export, BASE, later));
        // Nor from a base no push starts from: no commit, as GitLab names the one before a
        // pipeline nothing was pushed for, or the job's own.
        let own = ci.sha.clone().unwrap();
        for (export, base) in [
            (export.as_str(), "abc123"),
            (export.as_str(), ""),
            (export.as_str(), &"0".repeat(40)),
            (export.as_str(), &"0".repeat(64)),
            (export.as_str(), own.as_str()),
            ("export:x", BASE),
            (sealed.id.as_str(), BASE),
        ] {
            let bad = issue(&ci, Some(&part), export, base, now).unwrap();
            assert!(
                matches!(bad, Err(Refused::Invalid(_))),
                "{export} {base}: {bad:?}"
            );
        }
        // A sha256 repository's commits do as well.
        let long = CiClaims {
            sha: Some("ab".repeat(32)),
            ..source(102).0
        };
        put(&a, &long, &[("out/a.iso", b"the image")]);
        let sealed_long = a.seal(&long, "out", None).unwrap().unwrap();
        let export_long = format!("export:{}", sealed_long.id);
        issue(&long, Some(&part), &export_long, &"1".repeat(64), now)
            .unwrap()
            .unwrap();
        // A job its rules have hand to several branches names the one, among them.
        let several = Handoff {
            issue: vec!["main".into(), "release".into()],
            redeem: Vec::new(),
        };
        let to = |target| a.issue_ticket(&ci, Some(&several), (&export, target, BASE), now);
        assert!(matches!(to(None).unwrap(), Err(Refused::Invalid(_))));
        let why = denied(to(Some("stable")));
        assert!(why.contains("stable"), "{why}");
        assert_eq!(to(Some("release")).unwrap().unwrap().target, "release");
        let why = denied(a.issue_ticket(&ci, Some(&part), (&export, Some("release"), BASE), now));
        assert!(why.contains("release"), "{why}");
        // A pipeline holds so many.
        for _ in 2..MAX_PER_PIPELINE {
            issue(&ci, Some(&part), &export, BASE, now)
                .unwrap()
                .unwrap();
        }
        let more = issue(&ci, Some(&part), &export, BASE, now).unwrap();
        assert_eq!(more, Err(Refused::TooMany));
        assert_eq!(a.sweep_tickets(later + 60).unwrap(), MAX_PER_PIPELINE + 1);
    }

    /// The target branch's pipeline publishes the sealed tree, promoted; a job that is not
    /// one the ticket is for redeems nothing, and takes nothing from the ticket's pipeline.
    #[test]
    fn a_promotion_publishes_the_sealed_tree() {
        let a = open("handoff-redeem");
        let (ticket, export) = ticket(&a, 100);
        let (ci, part) = target(300);
        let now = vk_peer::now_secs();
        // The space moves on after the seal: what is handed over does not.
        put(&a, &source(100).0, &[("out/a.iso", b"rebuilt since")]);

        let wrong: Vec<(&str, CiClaims, Option<Handoff>)> = vec![
            ("publisher", ci.clone(), None),
            ("publisher", ci.clone(), Some(source(100).1)),
            // Another ref's tickets, or another issuer's.
            (
                "redeem a ticket",
                ci.clone(),
                Some(redeems(&[("integration/release/*", "push-commits")])),
            ),
            (
                "redeem a ticket",
                ci.clone(),
                Some(redeems(&[("integration/main/*", "push-hotfix")])),
            ),
            // Two rules, one naming the ref and the other the issuer, are not one naming both.
            (
                "redeem a ticket",
                ci.clone(),
                Some(redeems(&[
                    ("integration/main/*", "push-hotfix"),
                    ("hotfix/*", "push-commits"),
                ])),
            ),
            // A ticket for `main`, on another branch whose rule takes the same ref's.
            (
                "redeem a ticket",
                CiClaims {
                    git_ref: "release".into(),
                    ..ci.clone()
                },
                Some(redeems(&[("integration/**", "push-commits")])),
            ),
            (
                "another base",
                CiClaims {
                    before_sha: Some("2".repeat(40)),
                    ..ci.clone()
                },
                Some(part.clone()),
            ),
            // A pipeline no push started: run by hand, by the API, on a schedule.
            (
                "a push to the branch started",
                CiClaims {
                    before_sha: None,
                    ..ci.clone()
                },
                Some(part.clone()),
            ),
            (
                "a push to the branch started",
                CiClaims {
                    before_sha: Some("0".repeat(40)),
                    ..ci.clone()
                },
                Some(part.clone()),
            ),
            (
                "commit",
                CiClaims {
                    sha: Some("cd".repeat(20)),
                    ..ci.clone()
                },
                Some(part.clone()),
            ),
            (
                "protected",
                CiClaims {
                    protected: false,
                    ..ci.clone()
                },
                Some(part.clone()),
            ),
            (
                "protected",
                CiClaims {
                    ref_type: Some(RefType::Tag),
                    ..ci.clone()
                },
                Some(part.clone()),
            ),
            (
                "project",
                CiClaims {
                    project_id: 8,
                    ..ci.clone()
                },
                Some(part.clone()),
            ),
        ];
        for (what, ci, part) in &wrong {
            let why = denied(a.redeem_ticket(&ticket, ci, part.as_ref(), now));
            assert!(why.contains(what), "{what}: {why}");
        }
        let forged = format!("{}0", &ticket[..ticket.len() - 1]);
        let forged = match forged == ticket {
            true => format!("{}1", &ticket[..ticket.len() - 1]),
            false => forged,
        };
        denied(a.redeem_ticket(&forged, &ci, Some(&part), now));
        let none = a.redeem_ticket("vkh_x", &ci, Some(&part), now).unwrap();
        assert!(matches!(none, Err(Refused::Invalid(_))));

        // None of those redeemed it: the branch's pipeline does, by one rule among several,
        // and publishes the tree.
        let rules = redeems(&[
            ("hotfix/*", "push-hotfix"),
            ("integration/main/*", "push-commits"),
        ]);
        let handed = a.redeem_ticket(&ticket, &ci, Some(&rules), now);
        let handed = handed.unwrap().unwrap();
        assert_eq!(handed.export.id, export);
        let promoted = [trusting("release:ci-iso/main/", &[Trust::Promoted])];
        let ops = [
            add("main/a.iso", "handoff:a.iso"),
            add("main/doc", "handoff:doc"),
        ];
        publish(&a, &ci, Some(&handed), ("ci-iso", &promoted), &ops).unwrap();
        let dir = top("ci-iso");
        assert_eq!(content(&a, &dir, "main/a.iso"), sha(b"the image"));
        assert_eq!(listing(&a, &dir, "main/doc"), ["x"]);
        for path in ["main/a.iso", "main/doc/x"] {
            let Source::Export {
                id,
                sealer,
                promotion,
                ..
            } = source_of(&a, &dir, path)
            else {
                panic!("{path}: not from an export");
            };
            assert_eq!(id, export);
            assert_eq!(
                (sealer.pipeline, sealer.protected),
                (100, false),
                "the sealer, as it was"
            );
            let promotion = promotion.unwrap();
            assert_eq!(
                (promotion.source_pipeline, promotion.redeeming_pipeline),
                (100, 300)
            );
            assert!(!promotion.ticket.is_empty() && !ticket.contains(&promotion.ticket));
        }
        // A root that wants more takes only what a protected pipeline sealed.
        let protected = [trusting("release:delivery/", &[Trust::Protected])];
        let ops = [add("a.iso", "handoff:a.iso")];
        let refused = publish(&a, &ci, Some(&handed), ("delivery", &protected), &ops);
        assert!(
            matches!(refused, Err(BatchRefused::Denied { .. })),
            "{refused:?}"
        );
        // Without the ticket there is nothing handed over, by either name.
        let refused = publish(&a, &ci, None, ("ci-iso", &promoted), &ops);
        assert!(
            matches!(refused, Err(BatchRefused::Denied { .. })),
            "{refused:?}"
        );
        let ops = [add("main/b.iso", &format!("export:{export}/a.iso"))];
        let refused = publish(&a, &ci, Some(&handed), ("ci-iso", &promoted), &ops);
        assert!(
            matches!(refused, Err(BatchRefused::Conflict { .. })),
            "{refused:?}"
        );
        // What the integration pipeline publishes itself is not promoted.
        let (integration, _) = source(100);
        let refused = publish(&a, &integration, None, ("ci-iso", &promoted), &ops);
        assert!(
            matches!(refused, Err(BatchRefused::Denied { .. })),
            "{refused:?}"
        );
    }

    /// A request that redeemed a ticket in a store displaced before it ended is answered 503,
    /// though it is refused: the store served next does not know the ticket redeemed.
    #[tokio::test]
    async fn a_redemption_in_a_store_displaced_is_not_acknowledged() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for displaced in [false, true] {
            let a = open(&format!("handoff-displaced-{displaced}"));
            let (ticket, _) = ticket(&a, 100);
            let (ci, part) = target(300);
            let root = a.root().to_path_buf();
            let base = root.parent().unwrap().to_path_buf();
            let redeemed = {
                let tickets = tickets_file(&a, &source(100).0);
                move || {
                    std::fs::read_to_string(&tickets)
                        .unwrap()
                        .contains("build-iso")
                }
            };
            let mut handover = crate::handover::Handover::default();
            let served = std::sync::Arc::clone(&a.store().root);
            (handover.dirs.add(crate::handover::ARTIFACTS_DIR, served)).unwrap();
            handover.serve();
            let store = crate::Store::new(base.join("image")).unwrap();
            store.bind_artifacts(std::sync::Arc::new(a)).unwrap();
            let state = std::sync::Arc::new(crate::ServerState {
                store: std::sync::Arc::new(store),
                upstreams: vec![],
                locks: crate::lock::LockManager::new(),
                auth: crate::Authenticator::Shared(crate::auth::Auth::None),
                tls: None,
                s3: false,
                tokens: Default::default(),
                handover,
            });
            let signer = vk_peer::token::Signer::generate(&base.join("signer")).unwrap();
            let aud = "0".repeat(32);
            (state.tokens).open(&aud, vec![signer.public().clone()], &[]);
            let now = vk_peer::now_secs();
            let token = (signer.sign(vk_hub_proto::token::Claims {
                handoff: Some(part),
                kid: String::new(),
                aud,
                sub: "job:j1".into(),
                jti: vk_peer::token::new_jti().unwrap(),
                pipeline: None,
                iat: now - 1,
                exp: now + 600,
                grants: vec![],
                ci: Some(ci),
                dirs: vec![],
            }))
            .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(crate::serve_on(listener, state));

            // A batch, redeemed for before its body arrives.
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let head = format!(
                "POST /artifacts/dir/release:iso/main HTTP/1.1\r\nHost: x\r\n\
                 Connection: close\r\nAuthorization: Bearer {token}\r\n{HEADER}: {ticket}\r\n\
                 Content-Length: 1\r\n\r\n"
            );
            s.write_all(head.as_bytes()).await.unwrap();
            let redeeming = async {
                while !redeemed() {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            };
            (tokio::time::timeout(std::time::Duration::from_secs(60), redeeming).await)
                .expect("the ticket is not redeemed");
            if displaced {
                std::fs::rename(&root, base.join("moved")).unwrap();
                std::fs::create_dir(&root).unwrap();
            }
            // Not JSON: refused.
            s.write_all(b"x").await.unwrap();
            let mut answer = String::new();
            s.read_to_string(&mut answer).await.unwrap();
            let status = if displaced { "503" } else { "400" };
            assert_eq!(answer.split(' ').nth(1), Some(status), "{answer}");
        }
    }

    /// The first pipeline to redeem a ticket keeps it: its jobs, retried or not, redeem it
    /// again, in any directory, and no other pipeline does, whatever it would write.
    #[test]
    fn a_ticket_is_one_pipeline_s() {
        let a = open("handoff-once");
        let (ticket, _) = ticket(&a, 100);
        let (first, part) = target(300);
        let now = vk_peer::now_secs();
        a.redeem_ticket(&ticket, &first, Some(&part), now)
            .unwrap()
            .unwrap();
        let retried = CiClaims {
            job_id: 3009,
            job_name: "build-doc".into(),
            ..first.clone()
        };
        let again = a.redeem_ticket(&ticket, &retried, Some(&part), now + 60);
        let again = again.unwrap().unwrap();
        let grants = [trusting("release:ci-doc/main/", &[Trust::Promoted])];
        let ops = [add("main/x", "handoff:doc/x")];
        publish(&a, &retried, Some(&again), ("ci-doc", &grants), &ops).unwrap();
        // A second pipeline of the branch at the same commit, as a retried push or a child
        // forwarded the variable would be.
        let (second, _) = target(301);
        let why = denied(a.redeem_ticket(&ticket, &second, Some(&part), now));
        assert!(why.contains("another pipeline"), "{why}");
        // The ticket ends with its export.
        let ends = again.export.expires;
        denied(a.redeem_ticket(&ticket, &first, Some(&part), ends));
    }

    /// Four pipelines race for one ticket in separate directories. Only the winner publishes.
    #[test]
    fn racing_pipelines_redeem_a_ticket_once() {
        let a = open("handoff-race");
        let part = target(1).1;
        let now = vk_peer::now_secs();
        for round in 0..8u64 {
            let (ticket, _) = ticket(&a, 100 + round);
            let racers: Vec<u64> = (0..4).map(|n| 1000 + round * 10 + n).collect();
            let barrier = std::sync::Barrier::new(racers.len());
            let won: Vec<bool> = std::thread::scope(|s| {
                let handles: Vec<_> = racers
                    .iter()
                    .map(|&pipeline| {
                        let (a, ticket, part, barrier) = (&a, &ticket, &part, &barrier);
                        s.spawn(move || {
                            let (ci, _) = target(pipeline);
                            barrier.wait();
                            let Ok(handed) = a.redeem_ticket(ticket, &ci, Some(part), now).unwrap()
                            else {
                                return false;
                            };
                            let name = format!("d{pipeline}");
                            let grants =
                                [trusting(&format!("release:{name}/"), &[Trust::Promoted])];
                            let ops = [add("a.iso", "handoff:a.iso")];
                            publish(a, &ci, Some(&handed), (&name, &grants), &ops).unwrap();
                            true
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            assert_eq!(
                won.iter().filter(|w| **w).count(),
                1,
                "round {round}: {won:?}"
            );
            for (pipeline, won) in racers.iter().zip(&won) {
                let published = a.current(&top(&format!("d{pipeline}"))).unwrap().is_some();
                assert_eq!(published, *won, "pipeline {pipeline}");
            }
        }
    }

    /// A ticket kept with a base no push starts from, as an earlier registry issued them, or
    /// with a field this registry does not know, is redeemed by no one; and the row stays as
    /// it is, whatever else is issued or swept, until it expires.
    #[test]
    fn a_ticket_kept_in_another_shape_is_never_redeemed() {
        let a = open("handoff-foreign");
        let (issuer, issues) = source(100);
        let now = vk_peer::now_secs();
        let own = issuer.sha.clone().unwrap();
        let rewrite = |ticket: &str, f: &dyn Fn(&mut serde_json::Value)| {
            let (owner, key) = handles::parse(&KIND, ticket).unwrap();
            let _lock = a.lock_handles(&KIND, &owner).unwrap();
            let mut rows = a.read_handles(&KIND, &owner).unwrap();
            let row = rows.iter_mut().find(|r| handles::key_of(r) == key).unwrap();
            f(row);
            a.write_handles(&KIND, &owner, &rows).unwrap();
            rows.into_iter()
                .find(|r| handles::key_of(r) == key)
                .unwrap()
        };
        // Its base the commit itself: a pipeline that names it as the one before redeems
        // nothing.
        let (same, _) = ticket(&a, 100);
        rewrite(&same, &|row| row["base"] = serde_json::json!(own));
        let (ci, part) = target(300);
        let unmoved = CiClaims {
            before_sha: Some(own.clone()),
            ..ci.clone()
        };
        let why = denied(a.redeem_ticket(&same, &unmoved, Some(&part), now));
        assert!(why.contains("another base"), "{why}");
        // Its base no commit: nor does one no push started.
        let zero = "0".repeat(40);
        rewrite(&same, &|row| row["base"] = serde_json::json!(zero));
        let api = CiClaims {
            before_sha: Some(zero.clone()),
            ..ci.clone()
        };
        let why = denied(a.redeem_ticket(&same, &api, Some(&part), now));
        assert!(why.contains("a push to the branch started"), "{why}");
        // A field from a later release, which may restrict it: not a ticket here.
        let (newer, export) = self::ticket(&a, 100);
        let kept = rewrite(&newer, &|row| row["only_job"] = serde_json::json!("deploy"));
        let why = denied(a.redeem_ticket(&newer, &ci, Some(&part), now));
        assert!(why.contains("unknown or expired"), "{why}");
        // It is kept, field and all, through another ticket's issue and a sweep.
        let export = format!("export:{export}");
        a.issue_ticket(&issuer, Some(&issues), (&export, None, BASE), now)
            .unwrap()
            .unwrap();
        assert_eq!(a.sweep_tickets(now).unwrap(), 0);
        let (owner, _) = handles::parse(&KIND, &newer).unwrap();
        let rows = a.read_handles(&KIND, &owner).unwrap();
        assert!(rows.contains(&kept), "{rows:?}");
        assert_eq!(rows.len(), 3);
        denied(a.redeem_ticket(&newer, &ci, Some(&part), now));
    }

    /// A crash between rename and directory sync leaves redemption unacknowledged.
    /// A retry that finds the redemption must sync it first, even after restart.
    /// If a power cut lost the rename, another pipeline can claim the ticket.
    #[test]
    fn a_redemption_is_durable_before_it_is_answered() {
        use log::Event;
        let now = vk_peer::now_secs();
        let (first, part) = target(300);
        let (second, _) = target(301);
        // The write's events: the file synced, renamed, and its directory synced.
        for (restart, power_cut) in [(false, false), (true, false), (true, true)] {
            let at = format!("restart {restart}, power cut {power_cut}");
            let a = open(&format!("handoff-crash-{restart}-{power_cut}"));
            let (ticket, _) = ticket(&a, 100);
            let file = tickets_file(&a, &source(100).0);
            let before = std::fs::read(&file).unwrap();
            log::start();
            log::crash_after(2);
            let crashed = a.redeem_ticket(&ticket, &first, Some(&part), now);
            let events = log::take();
            let e = crashed.unwrap_err();
            assert!(format!("{e:#}").contains(log::CRASHED), "{at}: {e:#}");
            assert_eq!(events.last(), Some(&Event::Renamed(file.clone())), "{at}");
            if power_cut {
                // The rename was never synced: the file is as it was.
                std::fs::write(&file, &before).unwrap();
            }
            let a = match restart {
                true => reopened(a),
                false => a,
            };
            if power_cut {
                // Nobody was told it was redeemed: another pipeline may be the one.
                a.redeem_ticket(&ticket, &second, Some(&part), now)
                    .unwrap()
                    .unwrap();
                let why = denied(a.redeem_ticket(&ticket, &first, Some(&part), now));
                assert!(why.contains("another pipeline"), "{at}: {why}");
                continue;
            }
            // The retry finds the redemption made, and syncs it before answering.
            log::start();
            let retried = a.redeem_ticket(&ticket, &first, Some(&part), now);
            let events = log::take();
            retried.unwrap().unwrap();
            let dir = file.parent().unwrap().to_path_buf();
            assert!(
                events.contains(&Event::Synced(file.clone()))
                    && events.contains(&Event::SyncedDir(dir)),
                "{at}: {events:?}"
            );
            // Known durable, it is read without a write from then on.
            log::start();
            let again = a.redeem_ticket(&ticket, &first, Some(&part), now);
            assert_eq!(log::take(), [], "{at}");
            again.unwrap().unwrap();
            let why = denied(a.redeem_ticket(&ticket, &second, Some(&part), now));
            assert!(why.contains("another pipeline"), "{at}: {why}");
        }
    }

    /// A batch publishes what a ticket hands over only while the export lives: redeemed in
    /// time and applied once it expired, collected or not, it is refused.
    #[test]
    fn a_handoff_ends_with_its_export_whenever_it_was_redeemed() {
        let a = open("handoff-expired");
        let (issuer, issues) = source(100);
        let (ci, part) = target(300);
        put(&a, &issuer, &[("out/a.iso", b"the image")]);
        // Sealed for a few seconds, longer if this machine is too slow to redeem it in time.
        let mut ttl = 2;
        let handed = loop {
            let sealed = a.seal(&issuer, "out", Some(ttl)).unwrap().unwrap();
            let export = format!("export:{}", sealed.id);
            let now = vk_peer::now_secs();
            let redeemed = (a.issue_ticket(&issuer, Some(&issues), (&export, None, BASE), now))
                .unwrap()
                .ok()
                .and_then(|i| {
                    let handed = a.redeem_ticket(&i.ticket, &ci, Some(&part), now);
                    handed.unwrap().ok()
                });
            match redeemed {
                Some(handed) => break handed,
                None => ttl *= 2,
            }
            assert!(ttl < 120, "never redeemed in time");
        };
        while vk_peer::now_secs() < handed.export.expires {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let promoted = [trusting("release:ci-iso/main/", &[Trust::Promoted])];
        let ops = [add("main/a.iso", "handoff:a.iso")];
        let expired = |at: &str| {
            let refused = publish(&a, &ci, Some(&handed), ("ci-iso", &promoted), &ops);
            match refused {
                Err(BatchRefused::Conflict { reason, .. }) => {
                    assert!(reason.contains("expired"), "{at}: {reason}")
                }
                other => panic!("{at}: {other:?}"),
            }
            assert!(a.current(&top("ci-iso")).unwrap().is_none(), "{at}");
        };
        expired("before gc");
        a.gc(
            std::time::Duration::ZERO,
            std::time::Duration::from_secs(60),
            false,
        )
        .unwrap();
        expired("after gc");
    }
}
