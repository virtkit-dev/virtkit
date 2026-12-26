use vk_hub_proto::token::{DirGrant, Trust};

use super::super::batch::tests::{
    add, content, grant, job, link, listing, open, open_spec, provenance_at, remove, replace, sha,
    spec_at, top, upload,
};
use super::super::batch::{Done, Outcome};
use super::super::durable::log;
use super::super::exports::tests::{put, source_of, trusting};
use super::super::objects::{self, Retention, Source};
use super::*;

/// The issuer job of an integration pipeline, and the branches the hub's rule lets it share with.
fn source(pipeline: u64) -> (CiClaims, Shares) {
    let ci = CiClaims {
        job_name: "push-commits".into(),
        ..job(pipeline, "integration/main/fix", true)
    };
    let part = Shares {
        to: vec!["main".into()],
        ..Shares::default()
    };
    (ci, part)
}

/// A job of the pipeline the push to the target branch starts.
fn target(pipeline: u64) -> CiClaims {
    CiClaims {
        source: Some("push".into()),
        ..job(pipeline, "main", true)
    }
}

fn space_of(ci: &CiClaims) -> Directory {
    super::space_of(&owner_of(ci))
}

fn paths(paths: &[&str]) -> Vec<String> {
    paths.iter().map(|p| p.to_string()).collect()
}

/// Open the store of `a` again, as a registry that restarts does.
fn reopened(a: Artifacts) -> Artifacts {
    let root = a.root().parent().unwrap().to_path_buf();
    drop(a);
    Artifacts::open(&spec_at(&root), &root.join("image")).unwrap()
}

/// The file holding the shares of `ci`'s pipeline.
fn shares_file(a: &Artifacts, ci: &CiClaims) -> std::path::PathBuf {
    a.root()
        .join("shares")
        .join(&ci.gitlab)
        .join(ci.project_id.to_string())
        .join(format!("{}.json", ci.pipeline))
}

/// Make the space `space` expire now, with the files it has.
fn expire(a: &Artifacts, space: &Directory) {
    let txn = a.begin(space).unwrap();
    let (_, r) = txn.current().unwrap().unwrap();
    let tree = objects::tree(a.entries(&r.current).unwrap()).unwrap();
    let tree = txn.put_tree(&tree).unwrap();
    let now = vk_peer::now_secs();
    txn.commit(&tree, Retention::Expires(now - 1), r.owner, false, now)
        .unwrap();
}

/// Share `out/iso` and `notes` from a new integration pipeline, whose space has other files too.
/// Return the token.
fn shared(a: &Artifacts, pipeline: u64) -> String {
    let (ci, part) = source(pipeline);
    let files: [(&str, &[u8]); 4] = [
        ("out/iso/a.iso", b"the image"),
        ("out/iso/doc/x", b"x"),
        ("out/log", b"not shared"),
        ("notes", b"notes"),
    ];
    put(a, &ci, &files);
    let what = paths(&["out/iso/", "notes"]);
    (a.share(&ci, Some(&part), (&what, None), None))
        .unwrap()
        .unwrap()
        .token
}

fn try_receive(
    a: &Artifacts,
    token: &str,
    ci: &CiClaims,
) -> Result<std::result::Result<(), Refused>> {
    a.receive(
        token,
        (ci, ci.source.as_deref()),
        None,
        (vk_peer::now_secs(), true),
    )
}

fn receive(a: &Artifacts, token: &str, ci: &CiClaims) -> std::result::Result<(), Refused> {
    try_receive(a, token, ci).unwrap()
}

fn batch(
    a: &Artifacts,
    ci: &CiClaims,
    (dir, grants): (&Directory, &[DirGrant]),
    ops: &[Op],
) -> std::result::Result<Done, BatchRefused> {
    let w = Writer::Job {
        ci,
        grants,
        lent: None,
        receiving: None,
    };
    a.apply(dir, "", ops, &w, None).unwrap()
}

fn denied<T: std::fmt::Debug>(r: std::result::Result<T, Refused>) -> String {
    match r {
        Err(Refused::Denied(why)) => why,
        other => panic!("not denied: {other:?}"),
    }
}

fn expired<T: std::fmt::Debug>(r: std::result::Result<T, Refused>) {
    assert!(matches!(r, Err(Refused::Expired(_))), "{r:?}");
}

/// Only the job that the hub's rule names as issuer shares files, only with a branch the rule
/// allows, and only files that exist in the space of its own pipeline.
#[test]
fn the_rule_s_issuer_shares_paths_of_its_own_space() {
    let a = open("share-issue");
    let (ci, part) = source(100);
    put(&a, &ci, &[("out/a.iso", b"the image"), ("out/b", b"b")]);
    let share = |ci: &CiClaims, part: Option<&Shares>, what: &[&str], target: Option<&str>| {
        a.share(ci, part, (&paths(what), target), None).unwrap()
    };
    let shared = share(&ci, Some(&part), &["out/a.iso"], None).unwrap();
    assert!(shared.token.starts_with("vks_"));
    assert_eq!(shared.target.as_deref(), Some("main"));
    for part in [None, Some(&Shares::default())] {
        let why = denied(share(&ci, part, &["out"], None));
        assert!(why.contains("issuer"), "{why}");
    }
    let tag = CiClaims {
        ref_type: Some(RefType::Tag),
        ..ci.clone()
    };
    denied(share(&tag, Some(&part), &["out"], None));
    for what in [&[][..], &[""], &["/"], &["out", "../x"], &["out/.."]] {
        let bad = share(&ci, Some(&part), what, None);
        assert!(matches!(bad, Err(Refused::Invalid(_))), "{what:?}: {bad:?}");
    }
    let many: Vec<String> = (0..=MAX_PATHS).map(|i| format!("p{i}")).collect();
    let bad = a.share(&ci, Some(&part), (&many, None), None).unwrap();
    assert!(matches!(bad, Err(Refused::Invalid(_))), "{bad:?}");
    // A path that the space does not have is refused, even if the space has the other paths.
    let (other, _) = source(101);
    for (ci, what) in [
        (&ci, &["out", "gone"][..]),
        (&ci, &["out", "out/gone"]),
        (&other, &["out"]),
    ] {
        let gone = share(ci, Some(&part), what, None);
        assert!(matches!(gone, Err(Refused::Conflict(_))), "{gone:?}");
    }
    // A job that may share with several branches must name one of them.
    let several = Shares {
        to: vec!["main".into(), "release".into()],
        ..Shares::default()
    };
    let none = share(&ci, Some(&several), &["out"], None);
    assert!(matches!(none, Err(Refused::Invalid(_))), "{none:?}");
    let why = denied(share(&ci, Some(&several), &["out"], Some("stable")));
    assert!(why.contains("stable"), "{why}");
    let to = share(&ci, Some(&several), &["out"], Some("release")).unwrap();
    assert_eq!(to.target.as_deref(), Some("release"));
    let why = denied(share(&ci, Some(&part), &["out"], Some("release")));
    assert!(why.contains("release"), "{why}");
    // A pipeline can have at most MAX_PER_PIPELINE live shares.
    for _ in 2..MAX_PER_PIPELINE {
        share(&ci, Some(&part), &["out"], None).unwrap();
    }
    let more = share(&ci, Some(&part), &["out"], None);
    assert_eq!(more, Err(Refused::TooMany));
    // The refused share sealed no export: the pipeline would have kept that export for days.
    let exports = a.root().join("repos/export").join(&ci.gitlab);
    let exports = exports
        .join(ci.project_id.to_string())
        .join(ci.pipeline.to_string());
    let held = std::fs::read_dir(exports).unwrap().count();
    assert_eq!(held, MAX_PER_PIPELINE);
    let later = to.expires + 60;
    assert_eq!(a.sweep_shares(later).unwrap(), MAX_PER_PIPELINE);
}

/// A link can lead anywhere in the space, so sharing a link is refused. The job must share the
/// link's target instead.
#[test]
fn a_share_names_no_link() {
    let a = open("share-links");
    let (ci, part) = source(100);
    put(&a, &ci, &[("iso/a.iso", b"the image")]);
    let ops = [
        link("latest", "iso/a.iso"),
        link("isos", "iso"),
        link("iso/latest", "a.iso"),
    ];
    batch(&a, &ci, (&space_of(&ci), &[]), &ops).unwrap();
    for what in ["latest", "isos/a.iso", "iso/latest"] {
        let refused = a
            .share(&ci, Some(&part), (&paths(&[what]), None), None)
            .unwrap();
        match refused {
            Err(Refused::Conflict(why)) => assert!(why.contains("a symlink"), "{what}: {why}"),
            other => panic!("{what}: {other:?}"),
        }
    }
    // A directory is shared with the links in it. Naming a path below it too changes nothing.
    batch(
        &a,
        &ci,
        (&space_of(&ci), &[]),
        &[link("iso/x86/up", "../a.iso")],
    )
    .unwrap();
    let alone = a.share(&ci, Some(&part), (&paths(&["iso/x86"]), None), None);
    assert!(matches!(alone.unwrap(), Err(Refused::Conflict(_))));
    let token = (a.share(&ci, Some(&part), (&paths(&["iso/x86", "iso"]), None), None))
        .unwrap()
        .unwrap()
        .token;
    let to = target(300);
    receive(&a, &token, &to).unwrap();
    for link in ["iso/latest", "iso/x86/up"] {
        assert_eq!(
            content(&a, &space_of(&to), link),
            sha(b"the image"),
            "{link}"
        );
    }
}

/// The pipeline that the push starts finds the shared files at the same paths, as they were when
/// they were shared. No other pipeline receives them.
#[test]
fn the_pushed_pipeline_receives_what_was_shared() {
    let a = open("share-receive");
    let token = shared(&a, 100);
    // A later change to the space does not change the share.
    let (ci, part) = source(100);
    let ops = [replace("notes", &upload(&a, &ci, b"since"))];
    batch(&a, &ci, (&space_of(&ci), &[]), &ops).unwrap();
    let to = target(300);
    let on = |f: &dyn Fn(&mut CiClaims)| {
        let mut ci = to.clone();
        f(&mut ci);
        ci
    };
    for (what, ci) in [
        ("another project", on(&|c| c.project_id = 8)),
        ("is not protected", on(&|c| c.protected = false)),
        ("of the branch", on(&|c| c.ref_type = Some(RefType::Tag))),
        ("of the branch", on(&|c| c.git_ref = "release".into())),
        ("of commit", on(&|c| c.sha = Some("cd".repeat(20)))),
        ("of commit", on(&|c| c.sha = None)),
        ("\"schedule\"", on(&|c| c.source = Some("schedule".into()))),
        (
            "\"parent_pipeline\"",
            on(&|c| c.source = Some("parent_pipeline".into())),
        ),
        ("was not told", on(&|c| c.source = None)),
    ] {
        let why = denied(receive(&a, &token, &ci));
        assert!(why.contains(what), "{what}: {why}");
        assert!(a.current(&space_of(&ci)).unwrap().is_none());
    }
    let last = if token.ends_with('0') { '1' } else { '0' };
    let forged = format!("{}{last}", &token[..token.len() - 1]);
    denied(receive(&a, &forged, &to));
    let none = receive(&a, "vks_x", &to);
    assert!(matches!(none, Err(Refused::Invalid(_))));

    receive(&a, &token, &to).unwrap();
    let space = space_of(&to);
    assert_eq!(listing(&a, &space, ""), ["notes", "out"]);
    assert_eq!(listing(&a, &space, "out"), ["iso"]);
    assert_eq!(content(&a, &space, "notes"), sha(b"notes"));
    assert_eq!(content(&a, &space, "out/iso/a.iso"), sha(b"the image"));
    // Any job of the pipeline can present the token again, even once the share has expired. A
    // job of another pipeline cannot.
    let retried = on(&|c| c.job_id = 3009);
    let record = a.current(&space).unwrap().unwrap().0;
    let ends = vk_peer::now_secs() + exports::EXPORT_TTL + 60;
    let push = Some("push");
    a.receive(&token, (&retried, push), None, (ends, false))
        .unwrap()
        .unwrap();
    assert_eq!(a.current(&space).unwrap().unwrap().0, record);
    let why = denied(receive(&a, &token, &target(301)));
    assert!(why.contains("another pipeline"), "{why}");
    // The pipeline has received a share, so a second one is refused. Another pipeline can still
    // receive that second share.
    let second = shared(&a, 101);
    let why = denied(receive(&a, &second, &to));
    assert!(why.contains("another share"), "{why}");
    receive(&a, &second, &target(301)).unwrap();
    // A share that expires before any pipeline receives it is gone.
    let late = (a.share(&ci, Some(&part), (&paths(&["notes"]), None), None))
        .unwrap()
        .unwrap();
    let expired = a.receive(
        &late.token,
        (&target(302), push),
        None,
        (late.expires, true),
    );
    denied(expired.unwrap());
}

/// By default, sharing works between two protected branches or two unprotected branches.
#[test]
fn both_branches_have_the_same_protection() {
    let a = open("share-protection");
    let mut pipeline = 100;
    for (from, to) in [(true, true), (true, false), (false, true), (false, false)] {
        pipeline += 1;
        let (mut ci, part) = source(pipeline);
        ci.protected = from;
        put(&a, &ci, &[("notes", b"notes")]);
        let token = (a.share(&ci, Some(&part), (&paths(&["notes"]), None), None))
            .unwrap()
            .unwrap()
            .token;
        let mut pushed = target(pipeline + 200);
        pushed.protected = to;
        let received = receive(&a, &token, &pushed);
        if from == to {
            received.unwrap();
            assert_eq!(content(&a, &space_of(&pushed), "notes"), sha(b"notes"));
        } else {
            let why = denied(received);
            assert!(why.contains("or neither"), "{why}");
            assert!(a.current(&space_of(&pushed)).unwrap().is_none());
            // The refused pipeline did not use up the share.
            pushed.pipeline += 1000;
            pushed.protected = from;
            receive(&a, &token, &pushed).unwrap();
        }
    }
}

/// Only targets listed in `any_protection` may differ in protection from the source branch.
/// A grant that trusts only protected pipelines rejects a path shared by an unprotected branch.
/// The grant accepts a new export that the protected target seals from the same path.
#[test]
fn a_rule_can_lift_the_condition_on_protection() {
    let a = open("share-any-protection");
    let part = Shares {
        to: vec!["main".into(), "release".into()],
        any_protection: vec!["main".into()],
    };
    let shared = |pipeline: u64, protected: bool, to: &str| {
        let mut ci = source(pipeline).0;
        ci.protected = protected;
        put(&a, &ci, &[("out/notes", b"notes")]);
        let what = paths(&["out"]);
        let made = a.share(&ci, Some(&part), (&what, Some(to)), None);
        made.unwrap().unwrap().token
    };
    let pushed = |pipeline: u64, protected: bool, branch: &str| {
        let mut ci = target(pipeline);
        ci.protected = protected;
        ci.git_ref = branch.into();
        ci
    };
    receive(&a, &shared(101, true, "main"), &pushed(301, false, "main")).unwrap();
    let to = pushed(302, true, "main");
    receive(&a, &shared(102, false, "main"), &to).unwrap();
    for (trust, accepted) in [(Trust::Protected, false), (Trust::Promoted, true)] {
        let grants = [trusting("release:ci-iso/main/", &[trust])];
        let ops = [add("main/notes", "space:out/notes")];
        let done = batch(&a, &to, (&top("ci-iso"), &grants), &ops);
        assert_eq!(done.is_ok(), accepted, "{trust:?}: {done:?}");
    }
    let sealed = a.seal(&to, "out", None).unwrap().unwrap();
    let grants = [trusting("release:ci-iso/main/", &[Trust::Protected])];
    let ops = [add("main/sealed", &format!("export:{}", sealed.id))];
    batch(&a, &to, (&top("ci-iso"), &grants), &ops).unwrap();
    let token = shared(103, false, "release");
    let why = denied(receive(&a, &token, &pushed(303, true, "release")));
    assert!(why.contains("or neither"), "{why}");
}

/// Remove the source branch's protection status from the only share in `file`
/// to mimic older releases.
fn strip_protection(file: &std::path::Path) {
    fn strip(v: &mut serde_json::Value) -> usize {
        match v {
            serde_json::Value::Object(o) => {
                usize::from(o.remove("protected").is_some())
                    + o.values_mut().map(strip).sum::<usize>()
            }
            serde_json::Value::Array(a) => a.iter_mut().map(strip).sum(),
            _ => 0,
        }
    }
    let text = std::fs::read_to_string(file).unwrap();
    let mut rows: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(strip(&mut rows), 1);
    std::fs::write(file, serde_json::to_string(&rows).unwrap()).unwrap();
}

/// The registry refuses a pending share between branches if an older release did not record
/// the source branch's protection status.
#[test]
fn a_share_without_its_source_s_protection_is_refused() {
    let a = open("share-protection-unknown");
    let token = shared(&a, 100);
    strip_protection(&shares_file(&a, &source(100).0));
    for protected in [true, false] {
        let mut to = target(300);
        to.protected = protected;
        let why = denied(receive(&a, &token, &to));
        assert!(why.contains("share the files again"), "{why}");
    }
}

/// What a pipeline received before the upgrade stays available to its later jobs.
#[test]
fn a_share_received_before_the_upgrade_still_works() {
    let a = open("share-received-earlier");
    let token = shared(&a, 100);
    receive(&a, &token, &target(300)).unwrap();
    strip_protection(&shares_file(&a, &source(100).0));
    receive(&a, &token, &target(300)).unwrap();
    assert_eq!(content(&a, &space_of(&target(300)), "notes"), sha(b"notes"));
}

/// The pipeline cannot change what it received, and can write other files beside it.
#[test]
fn what_was_received_never_changes() {
    let a = open("share-frozen");
    let token = shared(&a, 100);
    let to = target(300);
    receive(&a, &token, &to).unwrap();
    let space = space_of(&to);
    let own = upload(&a, &to, b"own");
    for op in [
        replace("notes", &own),
        add("notes/x", &own),
        remove("notes"),
        replace("out/iso/a.iso", &own),
        add("out/iso/b.iso", &own),
        remove("out/iso/doc/x"),
        remove("out"),
        link("out", "notes"),
        // Refused even with the same content.
        add("notes", "space:notes"),
    ] {
        match batch(&a, &to, (&space, &[]), std::slice::from_ref(&op)) {
            Err(BatchRefused::Denied { reason, .. }) => {
                assert!(reason.contains("read-only"), "{op:?}: {reason}");
                assert!(
                    reason.contains("pipeline 100 shared it"),
                    "{op:?}: {reason}"
                );
            }
            other => panic!("{op:?}: {other:?}"),
        }
    }
    let ops = [add("out/log", &own), add("mine", "space:out/iso")];
    batch(&a, &to, (&space, &[]), &ops).unwrap();
    assert_eq!(listing(&a, &space, "out"), ["iso", "log"]);
    // The record still says what was received after those writes.
    let refused = batch(&a, &to, (&space, &[]), &[remove("notes")]);
    assert!(refused.is_err());
    batch(&a, &to, (&space, &[]), &[remove("mine/a.iso")]).unwrap();
}

/// The files that a pipeline received expire with the pipeline's space, 7 days after the last
/// change to the space. A job that presents the token after that is refused.
#[test]
fn a_token_is_refused_once_the_space_and_the_share_expired() {
    let a = open("share-space-expired");
    let token = shared(&a, 100);
    let to = target(300);
    receive(&a, &token, &to).unwrap();
    let space = space_of(&to);
    let push = to.source.as_deref();
    let late = vk_peer::now_secs() + exports::EXPORT_TTL + 60;
    // The share has expired, and the space has not.
    a.receive(&token, (&to, push), None, (late, true))
        .unwrap()
        .unwrap();
    expire(&a, &space);
    assert!(a.current(&space).unwrap().is_none());
    let why = denied(a.receive(&token, (&to, push), None, (late, true)).unwrap());
    assert!(why.contains("unknown or expired"), "{why}");
    assert!(a.current(&space).unwrap().is_none());
}

/// A pipeline that has its own file at a shared path receives nothing until it removes that
/// file. No other pipeline can receive the share meanwhile.
#[test]
fn a_share_replaces_nothing_the_pipeline_wrote() {
    let a = open("share-conflict");
    let token = shared(&a, 100);
    let to = target(300);
    put(&a, &to, &[("notes", b"own")]);
    let refused = receive(&a, &token, &to);
    assert!(matches!(refused, Err(Refused::Conflict(_))), "{refused:?}");
    let space = space_of(&to);
    assert_eq!(listing(&a, &space, ""), ["notes"]);
    denied(receive(&a, &token, &target(301)));
    batch(&a, &to, (&space, &[]), &[remove("notes")]).unwrap();
    receive(&a, &token, &to).unwrap();
    assert_eq!(content(&a, &space, "notes"), sha(b"notes"));
    // A file with the same content is no conflict: the share is received, and the file becomes
    // read-only.
    let token = shared(&a, 101);
    let to = target(301);
    put(
        &a,
        &to,
        &[("notes", b"notes"), ("out/iso/a.iso", b"the image")],
    );
    let refused = receive(&a, &token, &to);
    assert!(
        matches!(refused, Err(Refused::Conflict(_))),
        "out/iso is not what was shared: {refused:?}"
    );
    let ops = [remove("out/iso/a.iso"), remove("out/iso")];
    batch(&a, &to, (&space_of(&to), &[]), &ops).unwrap();
    receive(&a, &token, &to).unwrap();
    let ops = [remove("notes")];
    assert!(batch(&a, &to, (&space_of(&to), &[]), &ops).is_err());
    // The same goes when every shared file is already there.
    let (ci, part) = source(102);
    put(&a, &ci, &[("notes", b"notes")]);
    let token = (a.share(&ci, Some(&part), (&paths(&["notes"]), None), None))
        .unwrap()
        .unwrap()
        .token;
    let to = target(302);
    put(&a, &to, &[("notes", b"notes")]);
    receive(&a, &token, &to).unwrap();
    assert!(batch(&a, &to, (&space_of(&to), &[]), &ops).is_err());
}

/// A pipeline receives one share. A second one is refused, and another pipeline can still receive
/// it.
#[test]
fn a_share_refused_for_another_stays_free() {
    let a = open("share-choice");
    let (first, second) = (shared(&a, 100), shared(&a, 101));
    let to = target(300);
    // The pipeline has chosen the first share, though its space cannot receive it yet.
    put(&a, &to, &[("notes", b"own")]);
    let refused = receive(&a, &first, &to);
    assert!(matches!(refused, Err(Refused::Conflict(_))), "{refused:?}");
    let why = denied(receive(&a, &second, &to));
    assert!(why.contains("another share"), "{why}");
    receive(&a, &second, &target(301)).unwrap();
    // A share that went to another pipeline does not count: this pipeline can receive the next.
    let third = shared(&a, 102);
    let late = target(302);
    denied(receive(&a, &second, &late));
    receive(&a, &third, &late).unwrap();
    // Two shares presented at once: the pipeline receives one, and another pipeline the other.
    for round in 0..8u64 {
        let tokens = [shared(&a, 110 + 2 * round), shared(&a, 111 + 2 * round)];
        let to = target(400 + round);
        let barrier = std::sync::Barrier::new(2);
        let won: Vec<bool> = std::thread::scope(|s| {
            let handles: Vec<_> = (tokens.iter())
                .map(|token| {
                    let (a, to, barrier) = (&a, &to, &barrier);
                    s.spawn(move || {
                        barrier.wait();
                        receive(a, token, to).is_ok()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(won.iter().filter(|w| **w).count(), 1, "round {round}");
        let lost = won.iter().position(|w| !w).unwrap();
        receive(&a, &tokens[lost], &target(500 + round)).unwrap();
    }
}

/// Publishing a received path records a promotion. Publishing a copy of it does not.
#[test]
fn a_publication_from_what_was_received_is_promoted() {
    let a = open("share-publish");
    let token = shared(&a, 100);
    let to = target(300);
    receive(&a, &token, &to).unwrap();
    let promoted = [trusting("release:ci-iso/main/", &[Trust::Promoted])];
    let dir = top("ci-iso");
    let ops = [
        add("main/a.iso", "space:out/iso/a.iso"),
        add("main/doc", "space:out/iso/doc"),
    ];
    batch(&a, &to, (&dir, &promoted), &ops).unwrap();
    assert_eq!(content(&a, &dir, "main/a.iso"), sha(b"the image"));
    assert_eq!(listing(&a, &dir, "main/doc"), ["x"]);
    for path in ["main/a.iso", "main/doc/x"] {
        let Source::Export {
            sealer, promotion, ..
        } = source_of(&a, &dir, path)
        else {
            panic!("{path}: not from an export");
        };
        let sealer = (sealer.pipeline, sealer.protected);
        assert_eq!(sealer, (100, true), "the sealer is the job that shared");
        let promotion = promotion.unwrap();
        assert_eq!(
            (promotion.source_pipeline, promotion.redeeming_pipeline),
            (100, 300)
        );
        assert!(!promotion.ticket.is_empty() && !token.contains(&promotion.ticket));
    }
    let refused = |ci: &CiClaims, dir: &str, grants: &[DirGrant], source: &str| {
        let refused = batch(&a, ci, (&top(dir), grants), &[add("main/b", source)]);
        assert!(
            matches!(refused, Err(BatchRefused::Denied { .. })),
            "{source}: {refused:?}"
        );
    };
    // A protected-only grant accepts files sealed by the protected source job. It rejects
    // files shared between two unprotected branches.
    let protected = [trusting("release:ci-doc/main/", &[Trust::Protected])];
    let doc = (&top("ci-doc"), &protected[..]);
    batch(&a, &to, doc, &[add("main/notes", "space:notes")]).unwrap();
    let (mut open_source, part) = source(150);
    open_source.protected = false;
    put(&a, &open_source, &[("notes", b"notes")]);
    let token = a
        .share(&open_source, Some(&part), (&paths(&["notes"]), None), None)
        .unwrap()
        .unwrap()
        .token;
    let mut open_target = target(350);
    open_target.protected = false;
    receive(&a, &token, &open_target).unwrap();
    refused(&open_target, "ci-doc", &protected, "space:notes");
    // Neither a copy, nor a directory that also holds other files, nor a new export is promoted.
    let own = [
        add("copy", "space:notes"),
        add("out/log", &upload(&a, &to, b"own")),
    ];
    batch(&a, &to, (&space_of(&to), &[]), &own).unwrap();
    refused(&to, "ci-iso", &promoted, "space:copy");
    refused(&to, "ci-iso", &promoted, "space:out");
    let sealed = a.seal(&to, "out/iso", None).unwrap().unwrap();
    let export = format!("export:{}/a.iso", sealed.id);
    refused(&to, "ci-iso", &promoted, &export);
    // Nor is what the integration pipeline publishes itself.
    refused(&source(100).0, "ci-iso", &promoted, "space:notes");
    // A path that goes through `..` does not count as a received path.
    refused(&to, "ci-iso", &promoted, "space:out/iso/../log");
    refused(&to, "ci-iso", &promoted, "space:out/iso/../iso/a.iso");
    // A batch sent by a job cannot use `share:` as a source.
    let named = batch(
        &a,
        &to,
        (&dir, &promoted),
        &[add("main/c", "share:out/iso/a.iso")],
    );
    assert!(named.is_err(), "{named:?}");
}

/// Four pipelines with two jobs each present the same share at once. One pipeline receives it, and
/// both its jobs succeed.
#[test]
fn racing_pipelines_receive_a_share_once() {
    let a = open("share-race");
    for round in 0..8u64 {
        let token = shared(&a, 100 + round);
        let racers: Vec<u64> = (0..8).map(|n| 1000 + round * 10 + n / 2).collect();
        let barrier = std::sync::Barrier::new(racers.len());
        let won: Vec<bool> = std::thread::scope(|s| {
            let handles: Vec<_> = racers
                .iter()
                .map(|&pipeline| {
                    let (a, token, barrier) = (&a, &token, &barrier);
                    s.spawn(move || {
                        barrier.wait();
                        receive(a, token, &target(pipeline)).is_ok()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let of: std::collections::BTreeSet<u64> = (racers.iter().zip(&won))
            .filter(|(_, won)| **won)
            .map(|(p, _)| *p)
            .collect();
        assert_eq!(of.len(), 1, "round {round}: {won:?}");
        assert_eq!(won.iter().filter(|w| **w).count(), 2, "round {round}");
        for pipeline in racers {
            let holds = a.current(&space_of(&target(pipeline))).unwrap().is_some();
            assert_eq!(holds, of.contains(&pipeline), "pipeline {pipeline}");
        }
    }
}

/// No pipeline receives a share stored with a field that this registry does not know. Its row stays
/// unchanged until it expires, even when the pipeline shares again or gc runs.
#[test]
fn a_share_kept_in_another_shape_is_never_received() {
    let a = open("share-foreign");
    let token = shared(&a, 100);
    let (owner, key) = handles::parse(&KIND, &token).unwrap();
    let kept = {
        let _lock = a.lock_handles(&KIND, &owner).unwrap();
        let mut rows = a.read_handles(&KIND, &owner).unwrap();
        let row = rows.iter_mut().find(|r| handles::key_of(r) == key).unwrap();
        row["only_job"] = serde_json::json!("deploy");
        let kept = row.clone();
        a.write_handles(&KIND, &owner, &rows).unwrap();
        kept
    };
    let why = denied(receive(&a, &token, &target(300)));
    assert!(why.contains("unknown or expired"), "{why}");
    let (ci, part) = source(100);
    (a.share(&ci, Some(&part), (&paths(&["notes"]), None), None))
        .unwrap()
        .unwrap();
    assert_eq!(a.sweep_shares(vk_peer::now_secs()).unwrap(), 0);
    let rows = a.read_handles(&KIND, &owner).unwrap();
    assert!(rows.contains(&kept) && rows.len() == 2, "{rows:?}");
    denied(receive(&a, &token, &target(300)));
}

/// If a request is interrupted at any step, the next one finishes the work and replies once the
/// result is durable. No other pipeline can receive the share then, and this pipeline cannot
/// receive another share.
#[test]
fn a_share_cut_short_is_received_by_the_next_request() {
    use log::Event;
    let (first, second) = (target(300), target(301));
    let mut cut = 0;
    loop {
        cut += 1;
        let a = open("share-crash");
        let (token, other) = (shared(&a, 100), shared(&a, 101));
        log::start();
        log::crash_after(cut);
        let crashed = try_receive(&a, &token, &first);
        let before = log::take();
        let Err(e) = crashed else {
            crashed.unwrap().unwrap();
            break;
        };
        assert!(format!("{e:#}").contains(log::CRASHED), "{cut}: {e:#}");
        let a = match cut % 2 {
            0 => reopened(a),
            _ => a,
        };
        log::start();
        let retried = receive(&a, &token, &first);
        let after = log::take();
        retried.unwrap_or_else(|r| panic!("{cut}: {r:?}"));
        assert_eq!(content(&a, &space_of(&first), "notes"), sha(b"notes"));
        // The last file renamed by the interrupted request was synced by that request or by this
        // one.
        let named = [
            shares_file(&a, &source(100).0),
            a.root()
                .join("receipts")
                .join(&first.gitlab)
                .join(first.project_id.to_string())
                .join(format!("{}.json", first.pipeline)),
        ];
        let renamed = (before.iter()).rposition(|e| matches!(e, Event::Renamed(_)));
        if let Some(at) = renamed
            && let Event::Renamed(file) = &before[at]
            && (named.contains(file) || file.starts_with(a.root().join("repos/space")))
        {
            let synced = Event::SyncedDir(file.parent().unwrap().to_path_buf());
            assert!(
                before[at..].contains(&synced) || after.contains(&synced),
                "{cut}: {file:?}: {after:?}"
            );
        }
        let why = denied(receive(&a, &token, &second));
        assert!(why.contains("another pipeline"), "{cut}: {why}");
        denied(receive(&a, &other, &first));
        receive(&a, &other, &second).unwrap_or_else(|r| panic!("{cut}: {r:?}"));
        // Once the record is known to be durable, presenting the token writes nothing.
        receive(&a, &token, &first).unwrap();
        log::start();
        receive(&a, &token, &first).unwrap();
        assert_eq!(log::take(), [], "{cut}");
    }
    // At least two rows and one space are written, each staged, renamed and synced.
    assert!(cut > 9, "{cut}");
}

/// A request is interrupted before it learns that another pipeline has the share: its pipeline can
/// still receive another share.
#[test]
fn a_choice_cut_before_its_refusal_holds_nothing() {
    use log::Event;
    let a = open("share-lost-choice");
    let (lost, next) = (shared(&a, 100), shared(&a, 101));
    receive(&a, &lost, &target(300)).unwrap();
    let to = target(301);
    log::start();
    // Stop once the choice is written and synced: the file, its name, its directory.
    log::crash_after(3);
    let crashed = try_receive(&a, &lost, &to);
    let events = log::take();
    crashed.unwrap_err();
    assert!(
        matches!(events.get(1), Some(Event::Renamed(f)) if f.ends_with("301.json")),
        "{events:?}"
    );
    let a = reopened(a);
    receive(&a, &next, &to).unwrap();
    denied(receive(&a, &lost, &to));
}

/// A read-only registry accepts the token of a share already received, and gives no new share.
#[test]
fn a_read_only_registry_receives_nothing_new() {
    let a = open("share-read-only");
    let token = shared(&a, 100);
    let to = target(300);
    let ask = |writes| {
        let push = to.source.as_deref();
        (a.receive(&token, (&to, push), None, (vk_peer::now_secs(), writes))).unwrap()
    };
    assert_eq!(ask(false), Err(Refused::ReadOnly));
    // A request that would be refused anyway is refused, not told to try again later.
    let push = Some("push");
    let other = target(301);
    let stray = CiClaims {
        git_ref: "stable".into(),
        ..other.clone()
    };
    let now = vk_peer::now_secs();
    denied(
        a.receive(&token, (&stray, push), None, (now, false))
            .unwrap(),
    );
    let unknown = format!("{}x", &token[..token.len() - 1]);
    let refused = a
        .receive(&unknown, (&other, push), None, (now, false))
        .unwrap();
    assert!(
        matches!(refused, Err(Refused::Denied(_) | Refused::Invalid(_))),
        "{refused:?}"
    );
    assert!(a.current(&space_of(&to)).unwrap().is_none());
    assert!(!a.root().join("receipts").exists());
    ask(true).unwrap();
    ask(false).unwrap();
}

/// If a power cut undoes the write that gave the share to a pipeline, another pipeline can receive
/// the share.
#[test]
fn a_share_whose_gift_was_lost_is_free() {
    let a = open("share-power-cut");
    let token = shared(&a, 100);
    let file = shares_file(&a, &source(100).0);
    let before = std::fs::read(&file).unwrap();
    let mut cut = 0;
    // Stop just after the shares' file is renamed, before the rename is synced.
    while std::fs::read(&file).unwrap() == before {
        cut += 1;
        log::start();
        log::crash_after(cut);
        let crashed = try_receive(&a, &token, &target(300));
        log::take();
        crashed.unwrap_err();
    }
    std::fs::write(&file, &before).unwrap();
    receive(&a, &token, &target(301)).unwrap();
    let why = denied(receive(&a, &token, &target(300)));
    assert!(why.contains("another pipeline"), "{why}");
}

/// A batch that receives a share again changes nothing.
#[test]
fn a_share_is_received_once() {
    let a = open("share-once");
    let token = shared(&a, 100);
    let to = target(300);
    receive(&a, &token, &to).unwrap();
    let held = (a.current(&space_of(&to)).unwrap().unwrap().1)
        .received
        .unwrap();
    let export = Directory::Export {
        gitlab: to.gitlab.clone(),
        project_id: to.project_id,
        pipeline: 100,
        id: held.export.clone(),
    };
    let handed = Handed {
        export: a.export(&export).unwrap().unwrap(),
        received: *held,
        expires: vk_peer::now_secs() + 60,
    };
    let w = Writer::Job {
        ci: &to,
        grants: &[],
        lent: None,
        receiving: Some(&handed),
    };
    let ops = [add("notes", "share:notes")];
    let again = a.apply(&space_of(&to), "", &ops, &w, None).unwrap();
    assert_eq!(again.unwrap().ops, [Outcome::Unchanged]);
    let mut other = handed.clone();
    other.received.promotion.source_pipeline = 101;
    let w = Writer::Job {
        ci: &to,
        grants: &[],
        lent: None,
        receiving: Some(&other),
    };
    let refused = a.apply(&space_of(&to), "", &ops, &w, None).unwrap();
    assert!(
        matches!(refused, Err(BatchRefused::Denied { .. })),
        "{refused:?}"
    );
}

/// If the store's directory is replaced after the share is received and before the request
/// finishes, the reply is 503, even for a request that is refused: the new store has no record of
/// the share being received.
#[tokio::test]
async fn a_share_received_in_a_store_displaced_is_not_acknowledged() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for displaced in [false, true] {
        let a = open(&format!("share-displaced-{displaced}"));
        let share = shared(&a, 100);
        let ci = target(300);
        let root = a.root().to_path_buf();
        let base = root.parent().unwrap().to_path_buf();
        let space = root
            .join("repos/space")
            .join(&ci.gitlab)
            .join(ci.project_id.to_string())
            .join(ci.pipeline.to_string());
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
            share: None,
            images: None,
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

        // The registry receives the share before the body of the batch arrives.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "POST /artifacts/dir/release:iso/main HTTP/1.1\r\nHost: x\r\n\
             Connection: close\r\nAuthorization: Bearer {token}\r\n{HEADER}: {share}\r\n\
             Content-Length: 1\r\n\r\n"
        );
        s.write_all(head.as_bytes()).await.unwrap();
        let receiving = async {
            while !space.exists() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        (tokio::time::timeout(std::time::Duration::from_secs(60), receiving).await)
            .expect("the share is not received");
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

const PREFIX: &str = "ci-pipeline/gl/42";

/// A new image store beside the artifact store `a`.
fn image_store(a: &Artifacts) -> crate::Store {
    crate::Store::new(a.root().parent().unwrap().join("images")).unwrap()
}

fn prefix(ci: &CiClaims) -> String {
    format!("{PREFIX}/{}", ci.pipeline)
}

/// Publish an image with one layer, `content`, as job `ci` does: under the job's tag, then as
/// `current`. Return the digest of its manifest.
fn publish(s: &crate::Store, ci: &CiClaims, name: &str, content: &[u8]) -> String {
    publish_layers(s, ci, name, &[content])
}

/// [`publish`] with several layers.
fn publish_layers(s: &crate::Store, ci: &CiClaims, name: &str, layers: &[&[u8]]) -> String {
    let repository = format!("{}/images/{name}", prefix(ci));
    let layers: Vec<serde_json::Value> = (layers.iter())
        .map(|content| {
            let layer = s.put_blob(content).unwrap();
            s.record_blob(&repository, &layer[7..]).unwrap();
            serde_json::json!({ "digest": layer, "size": content.len() })
        })
        .collect();
    let body = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": crate::DEFAULT_MANIFEST_TYPE,
        "layers": layers,
    });
    let body = body.to_string();
    for tag in [format!("job-{}", ci.job_id), "current".into()] {
        let ctype = crate::DEFAULT_MANIFEST_TYPE;
        (s.put_manifest(&repository, &tag, ctype, body.as_bytes())).unwrap();
    }
    format!("sha256:{}", crate::sha256_hex_raw(body.as_bytes()))
}

/// The digest that `tag` of the image `name` resolves to for job `ci`, whose pipeline must also be
/// able to read the image's first layer.
fn image_of(s: &crate::Store, ci: &CiClaims, name: &str, tag: &str) -> Option<String> {
    let repository = format!("{}/images/{name}", prefix(ci));
    let (digest, body, _) = s.get_manifest(&repository, tag).unwrap()?;
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let layer = body["layers"][0]["digest"].as_str().unwrap();
    assert!(s.repo_has_blob(&repository, &layer[7..]), "{layer}");
    assert!(s.repo_has_manifest(&repository, &digest[7..]));
    Some(digest)
}

fn share_with(
    (a, s): (&Artifacts, &crate::Store),
    ci: &CiClaims,
    what: &[&str],
) -> std::result::Result<Shared, Refused> {
    let (_, part) = source(ci.pipeline);
    let prefix = prefix(ci);
    let images = Images {
        store: s,
        prefix: &prefix,
    };
    (a.share(ci, Some(&part), (&paths(what), None), Some(images))).unwrap()
}

fn receive_with(
    (a, s): (&Artifacts, &crate::Store),
    token: &str,
    ci: &CiClaims,
    now: u64,
) -> std::result::Result<(), Refused> {
    let prefix = prefix(ci);
    let images = Images {
        store: s,
        prefix: &prefix,
    };
    let from = (ci, ci.source.as_deref());
    a.receive(token, from, Some(images), (now, true)).unwrap()
}

/// A pipeline that receives an image finds it under the same name and cannot change it. This
/// pipeline receives no other share, and no other pipeline receives this share.
#[test]
fn an_image_is_received_under_its_name() {
    let a = open("share-image");
    let s = image_store(&a);
    let (ci, _) = source(100);
    let digest = publish(&s, &ci, "box", b"a disk");
    publish(&s, &ci, "other", b"not shared");
    let shared = share_with((&a, &s), &ci, &["box"]).unwrap();
    assert!(shared.token.starts_with("vksi_"));
    // The image is shared as it is now. An image published later under the same name is not shared.
    let later = CiClaims {
        job_id: ci.job_id + 1,
        ..ci.clone()
    };
    publish(&s, &later, "box", b"another disk");

    let to = target(300);
    let now = vk_peer::now_secs();
    let why = denied(receive(&a, &shared.token, &to));
    assert!(why.contains("ci-pipeline"), "{why}");
    let read_only = {
        let prefix = prefix(&to);
        let images = Images {
            store: &s,
            prefix: &prefix,
        };
        let from = (&to, Some("push"));
        a.receive(&shared.token, from, Some(images), (now, false))
    };
    assert_eq!(read_only.unwrap(), Err(Refused::ReadOnly));
    assert_eq!(image_of(&s, &to, "box", "current"), None);

    receive_with((&a, &s), &shared.token, &to, now).unwrap();
    receive_with((&a, &s), &shared.token, &to, now).unwrap();
    let made = format!("job-{}", ci.job_id);
    for tag in ["current", &made] {
        assert_eq!(
            image_of(&s, &to, "box", tag).as_ref(),
            Some(&digest),
            "{tag}"
        );
    }
    assert_eq!(image_of(&s, &to, "other", "current"), None);
    assert!(a.current(&space_of(&to)).unwrap().is_none(), "no files");
    let own = format!("{}/images/box", prefix(&to));
    assert!(
        s.put_manifest(&own, "current", crate::DEFAULT_MANIFEST_TYPE, b"{}")
            .is_err()
    );

    denied(receive_with((&a, &s), &shared.token, &target(301), now));
    let second = share_with((&a, &s), &ci, &["other"]).unwrap();
    denied(receive_with((&a, &s), &second.token, &to, now));
    receive_with((&a, &s), &second.token, &target(301), now).unwrap();
    // The pipeline that received the image cannot share it.
    let again = CiClaims {
        ref_type: Some(RefType::Branch),
        ..to.clone()
    };
    let refused = share_with((&a, &s), &again, &["box"]).unwrap_err();
    assert!(
        matches!(&refused, Refused::Conflict(why) if why.contains("that built the image")),
        "{refused:?}"
    );
}

/// A pipeline receives both the images and the files of a share, or neither.
#[test]
fn images_and_files_are_received_together() {
    let a = open("share-image-files");
    let s = image_store(&a);
    let (ci, _) = source(100);
    put(
        &a,
        &ci,
        &[("iso/a", b"iso"), ("box/x", b"x"), ("notes", b"n")],
    );
    let digest = publish(&s, &ci, "disk", b"a disk");
    let shared = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap();
    let now = vk_peer::now_secs();
    let to = target(300);
    receive_with((&a, &s), &shared.token, &to, now).unwrap();
    assert_eq!(image_of(&s, &to, "disk", "current").as_ref(), Some(&digest));
    assert_eq!(content(&a, &space_of(&to), "iso/a"), sha(b"iso"));

    // If the pipeline has another file at a shared path, it receives neither, and it can publish
    // its own image under the shared name.
    let shared = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap();
    let to = target(301);
    put(&a, &to, &[("iso/a", b"mine")]);
    let refused = receive_with((&a, &s), &shared.token, &to, now).unwrap_err();
    assert!(matches!(refused, Refused::Conflict(_)), "{refused:?}");
    assert_eq!(image_of(&s, &to, "disk", "current"), None);
    let own = publish(&s, &to, "disk", b"mine");
    assert_eq!(image_of(&s, &to, "disk", "current"), Some(own));

    // If the pipeline has its own image under the shared name, it receives neither.
    let shared = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap();
    let to = target(302);
    publish(&s, &to, "disk", b"mine");
    let theirs = |to: &CiClaims| {
        let repository = format!("{}/images/disk", prefix(to));
        s.repo_has_blob(&repository, &crate::sha256_hex_raw(b"a disk"))
    };
    let refused = receive_with((&a, &s), &shared.token, &to, now).unwrap_err();
    assert!(
        matches!(&refused, Refused::Conflict(why) if why.contains("disk")),
        "{refused:?}"
    );
    assert!(a.current(&space_of(&to)).unwrap().is_none());
    assert!(!theirs(&to) && theirs(&target(300)), "no blob is recorded");

    // If an image cannot be shared, the files named with it are not sealed either.
    let again = CiClaims {
        ref_type: Some(RefType::Branch),
        ..target(300)
    };
    let refused = share_with((&a, &s), &again, &["disk", "iso/"]).unwrap_err();
    assert!(matches!(refused, Refused::Conflict(_)), "{refused:?}");
    assert!(a.exports_of(&owner_of(&again)).unwrap().is_empty());

    // A name that is both an image and a directory is refused.
    publish(&s, &ci, "box", b"a disk");
    let both = share_with((&a, &s), &ci, &["box"]).unwrap_err();
    assert!(
        matches!(&both, Refused::Invalid(why) if why.contains("both")),
        "{both:?}"
    );
    share_with((&a, &s), &ci, &["box/x"]).unwrap();
    // If no image has the name, it must be the name of a file or directory.
    let files = share_with((&a, &s), &ci, &["notes"]).unwrap();
    assert!(files.token.starts_with("vks_"));
    assert!(share_with((&a, &s), &ci, &["nothing"]).is_err());
}

/// If the registry dies at any point while a pipeline receives images and files, the next request
/// finishes the work, in the same process or in a new one. No other pipeline receives the share.
#[test]
fn a_share_of_images_cut_short_is_received_by_the_next_request() {
    let (ci, to, now) = (source(100).0, target(300), vk_peer::now_secs());
    let mut cut = 0;
    let mut halfway = 0;
    loop {
        cut += 1;
        let a = open("share-image-crash");
        let s = image_store(&a);
        put(&a, &ci, &[("iso/a", b"iso")]);
        let digest = publish(&s, &ci, "disk", b"a disk");
        let shared = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap();
        let prefix = prefix(&to);
        let images = Images {
            store: &s,
            prefix: &prefix,
        };
        let from = (&to, Some("push"));
        log::start();
        log::crash_after(cut);
        let crashed = a.receive(&shared.token, from, Some(images), (now, true));
        log::take();
        let (_, key) = handles::parse(&IMAGES_KIND, &shared.token).unwrap();
        let noted = |a: &Artifacts| {
            let receipt = a.noted(&owner_of(&to), now).unwrap();
            receipt.is_some_and(|r| r.key == key)
        };
        let Err(e) = crashed else {
            // Everything is received. Only the write that notes it in the receipt failed: the
            // request succeeds, and the next one notes it.
            crashed.unwrap().unwrap();
            if noted(&a) {
                // The number of writes varies by a few from one run to another. This run was
                // interrupted after the write to the receipt: interrupt the next one earlier.
                cut -= 2;
                continue;
            }
            receive_with((&a, &s), &shared.token, &to, now).unwrap();
            assert!(noted(&a));
            break;
        };
        assert!(!noted(&a), "{cut}");
        assert!(format!("{e:#}").contains(log::CRASHED), "{cut}: {e:#}");
        let a = match cut % 2 {
            0 => reopened(a),
            _ => a,
        };
        let files = a.current(&space_of(&to)).unwrap().is_some();
        halfway += usize::from(s.received_images(&prefix, now).unwrap().is_some() && !files);
        receive_with((&a, &s), &shared.token, &to, now).unwrap_or_else(|r| panic!("{cut}: {r:?}"));
        assert_eq!(image_of(&s, &to, "disk", "current"), Some(digest), "{cut}");
        assert_eq!(content(&a, &space_of(&to), "iso/a"), sha(b"iso"), "{cut}");
        denied(receive_with((&a, &s), &shared.token, &target(301), now));
        // Once the process knows that the records are durable, a request writes nothing.
        receive_with((&a, &s), &shared.token, &to, now).unwrap();
        log::start();
        receive_with((&a, &s), &shared.token, &to, now).unwrap();
        assert_eq!(log::take(), [], "{cut}");
    }
    assert!(cut > 15 && halfway > 0, "{cut} {halfway}");
}

/// Presenting the token renews the seven-day lifetime at most once a day. A renewal that fails does
/// not fail the request. After the images expire, the registry says so, even if the files are left.
#[test]
fn received_images_last_while_jobs_present_the_share() {
    const DAY: u64 = 24 * 3600;
    let a = open("share-image-expiry");
    let s = image_store(&a);
    let (ci, _) = source(100);
    put(&a, &ci, &[("iso/a", b"iso")]);
    publish(&s, &ci, "disk", b"a disk");
    let shared = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap();
    let to = target(300);
    let now = vk_peer::now_secs();
    receive_with((&a, &s), &shared.token, &to, now).unwrap();
    let lasts = |now: u64| {
        s.received_images(&prefix(&to), now)
            .unwrap()
            .map(|h| h.expires)
    };
    assert_eq!(lasts(now), Some(now + 7 * DAY));
    // Past the share itself, which lasts three days.
    let later = now + 6 * DAY;
    receive_with((&a, &s), &shared.token, &to, later).unwrap();
    assert_eq!(lasts(later), Some(later + 7 * DAY));
    receive_with((&a, &s), &shared.token, &to, later + 60).unwrap();
    assert_eq!(lasts(later), Some(later + 7 * DAY), "once a day");
    // The images can still be used when the registry cannot write their new expiry.
    let due = later + 2 * DAY;
    let uploads = a.root().parent().unwrap().join("images/uploads");
    std::fs::remove_dir_all(&uploads).unwrap();
    std::fs::write(&uploads, b"not a directory").unwrap();
    s.renew_received(&prefix(&to), due).unwrap_err();
    receive_with((&a, &s), &shared.token, &to, due).unwrap();
    assert_eq!(lasts(due), Some(later + 7 * DAY));
    std::fs::remove_file(&uploads).unwrap();
    receive_with((&a, &s), &shared.token, &to, due).unwrap();
    assert_eq!(lasts(due), Some(due + 7 * DAY));
    // The files are still there.
    expired(receive_with((&a, &s), &shared.token, &to, due + 7 * DAY));
}

/// Once the images or the files have expired, a pipeline that received them and presents the token
/// gets a different refusal from any other pipeline, even after a restart and a gc.
#[test]
fn a_share_received_then_expired_is_told_from_one_never_received() {
    const DAY: u64 = 24 * 3600;
    let a = open("share-image-received-expired");
    let s = image_store(&a);
    let (ci, _) = source(100);
    put(&a, &ci, &[("iso/a", b"iso")]);
    publish(&s, &ci, "disk", b"a disk");
    let now = vk_peer::now_secs();
    let alone = share_with((&a, &s), &ci, &["disk"]).unwrap().token;
    let both = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap().token;
    let refused = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap().token;
    let unused = share_with((&a, &s), &ci, &["disk"]).unwrap().token;
    receive_with((&a, &s), &alone, &target(300), now).unwrap();
    receive_with((&a, &s), &both, &target(301), now).unwrap();
    // This pipeline chose the share, but could not receive it.
    put(&a, &target(302), &[("iso/a", b"mine")]);
    receive_with((&a, &s), &refused, &target(302), now).unwrap_err();

    // A job of pipeline 301 renews the images, then the files expire: only the images are left.
    let later = now + 6 * DAY;
    receive_with((&a, &s), &both, &target(301), later).unwrap();
    expire(&a, &space_of(&target(301)));
    let late = now + 8 * DAY;
    a.sweep_shares(late).unwrap();
    let a = reopened(a);
    let images = s.received_images(&prefix(&target(301)), late).unwrap();
    assert!(images.is_some(), "the images are still there");
    expired(receive_with((&a, &s), &both, &target(301), late));
    expired(receive_with((&a, &s), &alone, &target(300), late));
    // The pipeline can then publish its own image under the name.
    assert!(
        s.received_images(&prefix(&target(300)), late)
            .unwrap()
            .is_none()
    );

    for (token, pipeline) in [(&alone, 303), (&both, 300), (&refused, 302), (&unused, 303)] {
        let why = denied(receive_with((&a, &s), token, &target(pipeline), late));
        assert!(why.contains("unknown or expired"), "{pipeline}: {why}");
    }
    // The registry forgets the receipts after a year.
    let forgotten = later + RECEIPT_TTL;
    assert_eq!(a.sweep_shares(forgotten).unwrap(), 2);
    denied(receive_with((&a, &s), &alone, &target(300), forgotten));
}

/// Without an image prefix in the job's token, the registry cannot look for the image. The
/// refusal says so instead of only saying that the file does not exist.
#[test]
fn a_token_without_an_image_prefix_shares_no_image() {
    let a = open("share-image-no-prefix");
    let s = image_store(&a);
    let (ci, part) = source(100);
    put(&a, &ci, &[("notes", b"n")]);
    publish(&s, &ci, "box", b"a disk");
    let share = |what: &[&str]| (a.share(&ci, Some(&part), (&paths(what), None), None)).unwrap();
    let refused = share(&["box", "notes"]).unwrap_err();
    assert!(
        matches!(&refused, Refused::Conflict(why)
            if why.contains("pipeline/box does not exist") && why.contains("ci-pipeline")),
        "{refused:?}"
    );
    share(&["notes"]).unwrap();
}

/// The number of blobs among `events` that were synced.
fn blobs_synced(events: &[log::Event]) -> usize {
    let blob = |p: &std::path::Path| p.components().any(|c| c.as_os_str() == "blobs");
    let synced = |e: &&log::Event| matches!(e, log::Event::Synced(p) if blob(p));
    events.iter().filter(synced).count()
}

/// The layers of an image with many blobs.
fn many_layers() -> Vec<Vec<u8>> {
    (0..40u8).map(|i| vec![i; 8]).collect()
}

/// Sharing syncs each blob once, even one that two images have in common.
#[test]
fn a_shared_blob_is_synced_once() {
    let a = open("share-image-sync");
    let s = image_store(&a);
    let (ci, _) = source(100);
    let layers = many_layers();
    let layers: Vec<&[u8]> = layers.iter().map(Vec::as_slice).collect();
    publish_layers(&s, &ci, "box", &layers);
    publish_layers(&s, &ci, "disk", &layers[1..]);
    log::start();
    share_with((&a, &s), &ci, &["box", "disk"]).unwrap();
    // The two manifests differ. The index of the share is a blob too.
    assert_eq!(blobs_synced(&log::take()), layers.len() + 3);
}

/// When the registry hands over to an update while a pipeline shares or receives a large image,
/// the operation stops at the next blob with an error that says to retry. The retry succeeds, in
/// this process if the update fails and in the new one otherwise.
#[test]
fn sharing_and_receiving_images_stop_for_a_hand_over() {
    use std::sync::Arc;
    use std::time::Duration;
    let (ci, to, now) = (source(100).0, target(300), vk_peer::now_secs());
    let layers = many_layers();
    let layers: Vec<&[u8]> = layers.iter().map(Vec::as_slice).collect();
    // The hand-over begins on this thread, right after an event of the operation.
    let hand_over_after = |a: &Arc<Artifacts>, events: usize| {
        let a = Arc::clone(a);
        log::start();
        log::call_after(events, move || {
            assert!(!a.stop_writes(Duration::ZERO), "the operation is under way");
        });
    };
    let mut stopped = [0, 0];
    for resumes in [true, false] {
        // Each blob synced makes at least one event: both loops are hit at several places.
        for events in [1, 2, 3, 10, 20, 30, 40] {
            let a = Arc::new(open("share-image-hand-over"));
            let s = image_store(&a);
            put(&a, &ci, &[("iso/a", b"iso")]);
            let digest = publish_layers(&s, &ci, "disk", &layers);
            let ended = |a: Arc<Artifacts>| {
                assert!(a.stop_writes(Duration::ZERO), "the operation ended");
                if resumes {
                    a.resume_writes();
                    return a;
                }
                Arc::new(reopened(
                    Arc::into_inner(a).expect("the only user of the store"),
                ))
            };

            hand_over_after(&a, events);
            let refused = share_with((&a, &s), &ci, &["disk", "iso/"]);
            let synced = blobs_synced(&log::take());
            assert_eq!(refused, Err(Refused::HandingOver), "{events}");
            assert!(synced <= events, "{events}: {synced}");
            assert!(a.live_shares(&owner_of(&ci)).unwrap().is_empty());
            assert!(a.exports_of(&owner_of(&ci)).unwrap().is_empty());
            stopped[0] += 1;
            let a = ended(a);
            let shared = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap();

            hand_over_after(&a, events);
            let received = receive_with((&a, &s), &shared.token, &to, now);
            let synced = blobs_synced(&log::take());
            assert_eq!(received, Err(Refused::HandingOver), "{events}");
            assert!(synced <= events, "{events}: {synced}");
            assert_eq!(image_of(&s, &to, "disk", "current"), None, "{events}");
            stopped[1] += usize::from(synced > 0);
            let a = ended(a);
            // The pipeline chose the share before it stopped, and still receives it.
            receive_with((&a, &s), &shared.token, &to, now).unwrap();
            assert_eq!(image_of(&s, &to, "disk", "current"), Some(digest));
            assert_eq!(content(&a, &space_of(&to), "iso/a"), sha(b"iso"));
        }
    }
    assert!(stopped.iter().all(|n| *n > 0), "{stopped:?}");
}

/// A job of the child pipeline `pipeline` of `ci`'s pipeline.
fn child_of(ci: &CiClaims, pipeline: u64) -> CiClaims {
    CiClaims {
        source: Some("parent_pipeline".into()),
        pipeline,
        job_id: pipeline * 10,
        ..ci.clone()
    }
}

/// Share `what` of `ci`'s pipeline with its child pipelines, and let them write `write`. Return the
/// token.
fn shared_with_children(
    a: &Artifacts,
    ci: &CiClaims,
    what: &[&str],
    write: Option<&str>,
) -> String {
    let shared = a.share_with_children(ci, (&paths(what), write), None);
    let shared = shared.unwrap().unwrap();
    assert_eq!(shared.target, None);
    shared.token
}

/// Apply `op` to the space of the parent pipeline at `now`, through the share that gave `lent` to
/// job `child`.
fn write_parent(
    a: &Artifacts,
    child: &CiClaims,
    lent: &Lent,
    op: Op,
    now: u64,
) -> std::result::Result<Done, BatchRefused> {
    let w = Writer::Job {
        ci: child,
        grants: &[],
        lent: Some(lent),
        receiving: None,
    };
    (a.apply_at(&lent.space(), "", &[op], &w, None, &|| now)).unwrap()
}

/// Each retry of a trigger job starts another child pipeline, which receives the same share, up to
/// the maximum number of pipelines. No pipeline of another kind, ref or commit receives it.
#[test]
fn child_pipelines_receive_what_their_parent_shares() {
    let a = open("share-child");
    let ci = job(100, "feature", false);
    put(
        &a,
        &ci,
        &[("out/a.iso", b"the image"), ("log", b"not shared")],
    );
    let token = shared_with_children(&a, &ci, &["out/"], None);
    assert!(token.starts_with("vksc_"), "{token}");

    let child = |pipeline| child_of(&ci, pipeline);
    let on = |f: &dyn Fn(&mut CiClaims)| {
        let mut ci = child(200);
        f(&mut ci);
        ci
    };
    for (what, to) in [
        (
            "started by a trigger job",
            on(&|c| c.source = Some("push".into())),
        ),
        ("was not told", on(&|c| c.source = None)),
        ("branch \"feature\"", on(&|c| c.git_ref = "main".into())),
        (
            "branch \"feature\"",
            on(&|c| c.ref_type = Some(RefType::Tag)),
        ),
        ("of commit", on(&|c| c.sha = Some("cd".repeat(20)))),
        ("another project", on(&|c| c.project_id = 8)),
    ] {
        let why = denied(receive(&a, &token, &to));
        assert!(why.contains(what), "{what}: {why}");
        assert!(a.current(&space_of(&to)).unwrap().is_none(), "{what}");
    }
    let why = denied(receive(&a, &token, &ci));
    assert!(why.contains("this pipeline made the share"), "{why}");

    for pipeline in 0..MAX_CHILDREN as u64 {
        for _ in 0..2 {
            receive(&a, &token, &child(300 + pipeline)).unwrap();
        }
        let space = space_of(&child(300 + pipeline));
        assert_eq!(content(&a, &space, "out/a.iso"), sha(b"the image"));
        assert_eq!(listing(&a, &space, ""), ["out"]);
    }
    let late = child(400);
    let why = denied(receive(&a, &token, &late));
    assert!(why.contains("16 child pipelines"), "{why}");
    receive(&a, &token, &child(300)).unwrap();
    // The refused pipeline can still receive another share.
    let second = shared_with_children(&a, &ci, &["log"], None);
    receive(&a, &second, &late).unwrap();

    // A child pipeline cannot change what it received, can write other files beside it, and
    // receives one share.
    let first = child(300);
    let own = |path: &str| add(path, &upload(&a, &first, b"own"));
    let write = |op: Op| batch(&a, &first, (&space_of(&first), &[]), &[op]);
    assert!(matches!(
        write(own("out/b")),
        Err(BatchRefused::Denied { .. })
    ));
    write(own("mine")).unwrap();
    denied(receive(&a, &second, &first));
    // This share does not let it write in the parent's space.
    let why = denied(a.lent(&token, &first, vk_peer::now_secs()).unwrap());
    assert!(why.contains("--write"), "{why}");
}

/// What a child pipeline publishes from a share of its parent is not promoted, even if the parent
/// received the same files from a promoted share.
#[test]
fn what_a_parent_shares_is_not_promoted() {
    let a = open("share-child-publish");
    let token = shared(&a, 90);
    let ci = target(100);
    receive(&a, &token, &ci).unwrap();
    let token = shared_with_children(&a, &ci, &["notes"], None);
    let child = child_of(&ci, 300);
    receive(&a, &token, &child).unwrap();
    let publish = |ci: &CiClaims, trust: Trust| {
        let grants = [trusting("release:ci-iso/main/", &[trust])];
        let op = add(&format!("main/{}", ci.pipeline), "space:notes");
        batch(&a, ci, (&top("ci-iso"), &grants), &[op])
    };
    publish(&ci, Trust::Promoted).unwrap();
    let refused = publish(&child, Trust::Promoted);
    assert!(
        matches!(refused, Err(BatchRefused::Denied { .. })),
        "{refused:?}"
    );
    publish(&child, Trust::Protected).unwrap();
    let Source::Export {
        sealer, promotion, ..
    } = source_of(&a, &top("ci-iso"), "main/300")
    else {
        panic!("not from an export");
    };
    assert_eq!((sealer.pipeline, promotion), (100, None));
}

/// A share can let the child pipelines write one path of the parent's space, and contain nothing
/// else. They write there as the parent, and nowhere else.
#[test]
fn a_child_writes_the_path_its_parent_lends() {
    let a = open("share-child-write");
    let ci = job(100, "feature", false);
    put(&a, &ci, &[("out/a", b"a"), ("reports/old", b"old")]);
    let token = shared_with_children(&a, &ci, &[], Some("reports/"));
    let (child, other) = (child_of(&ci, 300), child_of(&ci, 301));
    let now = vk_peer::now_secs();
    let why = denied(a.lent(&token, &child, now).unwrap());
    assert!(why.contains("did not receive"), "{why}");
    receive(&a, &token, &child).unwrap();
    receive(&a, &token, &child).unwrap();
    assert!(a.current(&space_of(&child)).unwrap().is_none());
    denied(a.lent(&token, &other, now).unwrap());
    let elsewhere = CiClaims {
        project_id: 8,
        ..child.clone()
    };
    denied(a.lent(&token, &elsewhere, now).unwrap());

    let lent = a.lent(&token, &child, now).unwrap().unwrap();
    let write = |op: Op| write_parent(&a, &child, &lent, op, now);
    let file = upload(&a, &child, b"passed");
    write(add("reports/unit/a.xml", &file)).unwrap();
    write(remove("reports/old")).unwrap();
    for op in [
        add("out/b", &file),
        remove("out/a"),
        link("reports/l", "../out/a"),
    ] {
        let refused = write(op);
        assert!(
            matches!(refused, Err(BatchRefused::Denied { .. })),
            "{refused:?}"
        );
    }
    match write(add("out/b", &file)) {
        Err(BatchRefused::Denied { reason, .. }) => {
            assert!(reason.contains("use only parent/reports/"), "{reason}");
        }
        other => panic!("not denied: {other:?}"),
    }
    assert_eq!(listing(&a, &space_of(&ci), "reports"), ["unit"]);
    assert_eq!(lent.parent, owner_of(&ci));

    for no in [
        "",
        "../x",
        "a/*/b",
        &["d"; MAX_DEPTH as usize + 1].join("/"),
    ] {
        let refused = a.share_with_children(&ci, (&[], Some(no)), None).unwrap();
        assert!(
            matches!(refused, Err(Refused::Invalid(_))),
            "{no:?}: {refused:?}"
        );
    }
    let nothing = a.share_with_children(&ci, (&[], None), None).unwrap();
    assert!(matches!(nothing, Err(Refused::Invalid(_))), "{nothing:?}");
    // The token of a share with a pushed pipeline does not become one for child pipelines by
    // changing its prefix.
    let pushed = shared(&a, 90).replacen("vks_", "vksc_", 1);
    denied(receive(&a, &pushed, &other));
    assert!(a.lent(&pushed, &child, now).unwrap().is_err());
}

/// A batch authorized while the share was live changes nothing if the share has expired by the time
/// the batch gets the lock of the space.
#[test]
fn a_child_writes_nothing_once_the_share_has_expired() {
    let a = open("share-child-late");
    let ci = job(100, "feature", false);
    let now = vk_peer::now_secs();
    // The share expires with the space, sooner than the usual 3 days.
    let soon = now + 3600;
    let txn = a.begin(&space_of(&ci)).unwrap();
    let tree = txn.put_tree(&objects::tree(Vec::new()).unwrap()).unwrap();
    (txn.commit(&tree, Retention::Expires(soon), None, false, now)).unwrap();
    let token = shared_with_children(&a, &ci, &[], Some("reports/"));
    let child = child_of(&ci, 300);
    receive(&a, &token, &child).unwrap();
    let lent = a.lent(&token, &child, now).unwrap().unwrap();
    assert_eq!(lent.expires, soon);
    let file = upload(&a, &child, b"passed");
    let write = |op: Op, at| write_parent(&a, &child, &lent, op, at);
    let before = a.current(&space_of(&ci)).unwrap().unwrap().0;
    for op in [add("reports/a", &file), remove("reports/none")] {
        for at in [soon, soon + 60] {
            match write(op.clone(), at) {
                Err(BatchRefused::Denied { reason, .. }) => {
                    assert!(reason.contains("has expired"), "{reason}");
                }
                other => panic!("not denied: {other:?}"),
            }
        }
    }
    assert_eq!(a.current(&space_of(&ci)).unwrap().unwrap().0, before);
    write(add("reports/a", &file), soon - 1).unwrap();
    // A new request is refused because the share has expired.
    match a.lent(&token, &child, soon).unwrap() {
        Err(Refused::Expired(why)) => assert!(why.contains("parent/"), "{why}"),
        other => panic!("not expired: {other:?}"),
    }
}

/// The files of a share are not received once the share has expired, even if their export lasts
/// longer.
#[test]
fn a_child_receives_no_file_once_the_share_has_expired() {
    let a = open("share-child-late-files");
    let ci = job(100, "feature", false);
    put(&a, &ci, &[("notes", b"notes")]);
    let sealed = (a.seal_paths(&ci, &paths(&["notes"]))).unwrap().unwrap();
    let export = a.export(&export_of(&owner_of(&ci), &sealed.id));
    let to = child_of(&ci, 300);
    let now = vk_peer::now_secs();
    let expires = now + 3600;
    assert!(sealed.expires > expires);
    let handed = Handed {
        export: export.unwrap().unwrap(),
        received: Received {
            export: sealed.id.clone(),
            tree: sealed.tree.clone(),
            sealer: Box::new(ci.clone()),
            promotion: Promotion {
                ticket: "ab".repeat(32),
                source_pipeline: ci.pipeline,
                redeeming_pipeline: to.pipeline,
            },
            from_parent: true,
            paths: paths(&["notes"]),
        },
        expires,
    };
    let w = Writer::Job {
        ci: &to,
        grants: &[],
        lent: None,
        receiving: Some(&handed),
    };
    let ops = [add("notes", "share:notes")];
    let receive = |at| (a.apply_at(&space_of(&to), "", &ops, &w, None, &|| at)).unwrap();
    let refused = receive(expires);
    assert!(
        matches!(&refused, Err(BatchRefused::Conflict { reason, .. })
            if reason.contains("has expired")),
        "{refused:?}"
    );
    assert!(a.current(&space_of(&to)).unwrap().is_none());
    receive(expires - 1).unwrap();
}

/// The receipt of a pipeline is the only record of a share that contains neither files nor images.
/// The pipeline receives no other share, and its jobs can present the token after the share has
/// expired, even to a registry that has restarted, collected its garbage and become read-only.
#[test]
fn a_share_without_files_or_images_is_remembered() {
    let a = open("share-child-empty");
    let ci = job(100, "feature", false);
    let token = shared_with_children(&a, &ci, &[], Some("reports/"));
    let second = shared_with_children(&a, &ci, &[], Some("other/"));
    let (child, other) = (child_of(&ci, 300), child_of(&ci, 301));
    let now = vk_peer::now_secs();
    receive(&a, &token, &child).unwrap();
    let past = now + exports::EXPORT_TTL + 60;
    a.sweep_shares(past).unwrap();
    let a = reopened(a);
    let ask = |token: &str, ci: &CiClaims, at| {
        let from = (ci, ci.source.as_deref());
        a.receive(token, from, None, (at, false)).unwrap()
    };
    for at in [now, past] {
        ask(&token, &child, at).unwrap();
        let why = denied(ask(&second, &child, at));
        assert!(why.contains("another share"), "{why}");
        denied(ask(&token, &other, at));
    }
    expired(a.lent(&token, &child, past).unwrap());
    let forgotten = vk_peer::now_secs() + RECEIPT_TTL;
    denied(ask(&token, &child, forgotten));
}

/// If the registry dies at any point while a child pipeline receives a share, the next request
/// finishes the work, whatever the share contains. Then a request writes nothing.
#[test]
fn a_child_s_share_cut_short_is_received_by_the_next_request() {
    let (ci, now) = (job(100, "feature", false), vk_peer::now_secs());
    let to = child_of(&ci, 300);
    for what in [&[][..], &["notes"], &["disk"], &["disk", "notes"]] {
        let mut cut = 0;
        loop {
            cut += 1;
            let a = open("share-child-crash");
            let s = image_store(&a);
            put(&a, &ci, &[("notes", b"notes")]);
            let digest = publish(&s, &ci, "disk", b"a disk");
            let own = prefix(&ci);
            let images = Images {
                store: &s,
                prefix: &own,
            };
            let asked = (&paths(what)[..], Some("reports/"));
            let shared = a.share_with_children(&ci, asked, Some(images));
            let token = shared.unwrap().unwrap().token;
            let theirs = prefix(&to);
            let images = Images {
                store: &s,
                prefix: &theirs,
            };
            let from = (&to, to.source.as_deref());
            log::start();
            log::crash_after(cut);
            let crashed = a.receive(&token, from, Some(images), (now, true));
            log::take();
            let done = crashed.is_ok();
            if let Ok(received) = crashed {
                received.unwrap();
            }
            let a = match cut % 2 {
                0 => reopened(a),
                _ => a,
            };
            let ask = || receive_with((&a, &s), &token, &to, now);
            ask().unwrap_or_else(|r| panic!("{what:?} {cut}: {r:?}"));
            a.lent(&token, &to, now).unwrap().unwrap();
            if what.contains(&"notes") {
                assert_eq!(content(&a, &space_of(&to), "notes"), sha(b"notes"));
            }
            if what.contains(&"disk") {
                assert_eq!(image_of(&s, &to, "disk", "current"), Some(digest));
            }
            ask().unwrap();
            log::start();
            ask().unwrap();
            assert_eq!(log::take(), [], "{what:?} {cut}");
            if done {
                break;
            }
        }
        assert!(cut > 6, "{what:?} {cut}");
    }
}

/// When the registry hands over to an update, a child pipeline stops receiving the images, and
/// receives them with the next request.
#[test]
fn receiving_a_child_s_share_stops_for_a_hand_over() {
    use std::sync::Arc;
    use std::time::Duration;
    let (ci, now) = (job(100, "feature", false), vk_peer::now_secs());
    let to = child_of(&ci, 300);
    let layers = many_layers();
    let layers: Vec<&[u8]> = layers.iter().map(Vec::as_slice).collect();
    let a = Arc::new(open("share-child-hand-over"));
    let s = image_store(&a);
    let digest = publish_layers(&s, &ci, "disk", &layers);
    let own = prefix(&ci);
    let images = Images {
        store: &s,
        prefix: &own,
    };
    let shared = a.share_with_children(&ci, (&paths(&["disk"]), None), Some(images));
    let token = shared.unwrap().unwrap().token;
    let handing = Arc::clone(&a);
    log::start();
    log::call_after(20, move || {
        assert!(!handing.stop_writes(Duration::ZERO), "receiving");
    });
    let stopped = receive_with((&a, &s), &token, &to, now);
    log::take();
    assert_eq!(stopped, Err(Refused::HandingOver));
    assert_eq!(image_of(&s, &to, "disk", "current"), None);
    assert!(a.stop_writes(Duration::ZERO), "nothing writes any more");
    a.resume_writes();
    receive_with((&a, &s), &token, &to, now).unwrap();
    assert_eq!(image_of(&s, &to, "disk", "current"), Some(digest));
}

/// Child pipelines cannot change what the parent itself received from a share, even below the path
/// they can write. If the parent's space has no file yet, the share lasts the usual 3 days.
#[test]
fn a_parent_lends_neither_past_its_space_nor_what_it_received() {
    let a = open("share-child-bounds");
    let ci = target(100);
    receive(&a, &shared(&a, 90), &ci).unwrap();
    let token = shared_with_children(&a, &ci, &[], Some("out/"));
    let child = child_of(&ci, 300);
    receive(&a, &token, &child).unwrap();
    let now = vk_peer::now_secs();
    let lent = a.lent(&token, &child, now).unwrap().unwrap();
    let write = |op: Op| write_parent(&a, &child, &lent, op, now);
    let file = upload(&a, &child, b"theirs");
    for op in [add("out/iso/a.iso", &file), remove("out/iso")] {
        match write(op) {
            Err(BatchRefused::Denied { reason, .. }) => {
                assert!(reason.contains("parent/out/iso is read-only"), "{reason}");
            }
            other => panic!("not denied: {other:?}"),
        }
    }
    write(add("out/new", &file)).unwrap();
    // The space has no file yet, so it has no expiry that could shorten the share.
    let empty = job(101, "feature", false);
    let shared = a.share_with_children(&empty, (&[], Some("out/")), None);
    assert!(shared.unwrap().unwrap().expires >= now + exports::EXPORT_TTL);
}

/// The pipeline of a tag shares with its child pipelines. A grant that trusts only protected refs
/// refuses what they publish from the share if the tag is not protected.
#[test]
fn a_child_is_trusted_as_its_parent() {
    let a = open("share-child-trust");
    let tag = CiClaims {
        ref_type: Some(RefType::Tag),
        ..job(100, "v1", false)
    };
    put(&a, &tag, &[("notes", b"notes")]);
    let token = shared_with_children(&a, &tag, &["notes"], None);
    let child = child_of(&tag, 300);
    receive(&a, &token, &child).unwrap();
    let grants = [trusting("release:ci-iso/main/", &[Trust::Protected])];
    let op = add("main/x", "space:notes");
    let refused = batch(&a, &child, (&top("ci-iso"), &grants), &[op]);
    assert!(
        matches!(refused, Err(BatchRefused::Denied { .. })),
        "{refused:?}"
    );
}

/// Apply `ops` of `ci` to `dir`, with the share that gave `lent`.
fn batch_lent(
    a: &Artifacts,
    lent: &Lent,
    ci: &CiClaims,
    (dir, grants): (&Directory, &[DirGrant]),
    ops: &[Op],
) -> std::result::Result<Done, BatchRefused> {
    let w = Writer::Job {
        ci,
        grants,
        lent: Some(lent),
        receiving: None,
    };
    a.apply(dir, "", ops, &w, None).unwrap()
}

/// Without a `/` at the end, the path given to `--write` is one entry: a child pipeline can write a
/// file there, but no directory, and nothing below it.
#[test]
fn a_child_writes_no_directory_at_a_path_lent_as_a_file() {
    let a = open("share-child-write-file");
    let ci = job(100, "main", false);
    let token = shared_with_children(&a, &ci, &[], Some("qa"));
    let child = child_of(&ci, 300);
    receive(&a, &token, &child).unwrap();
    put(&a, &child, &[("reports/a", b"passed")]);
    let now = vk_peer::now_secs();
    let lent = a.lent(&token, &child, now).unwrap().unwrap();
    for (op, says) in [
        (add("qa", "space:reports"), "end the path given to"),
        (add("qa/a", "space:reports/a"), "use only parent/qa in"),
    ] {
        match write_parent(&a, &child, &lent, op, now) {
            Err(BatchRefused::Denied { reason, .. }) => assert!(reason.contains(says), "{reason}"),
            other => panic!("not denied: {other:?}"),
        }
    }
    write_parent(&a, &child, &lent, add("qa", "space:reports/a"), now).unwrap();
    assert_eq!(content(&a, &space_of(&ci), "qa"), sha(b"passed"));
}

/// What a child pipeline writes in its parent's space belongs to the parent: when the trigger job
/// is retried, the new child pipeline can replace it. Elsewhere a child pipeline writes as itself.
#[test]
fn what_a_child_writes_is_its_parent_s() {
    let a = open("share-child-owner");
    let ci = job(100, "main", false);
    let token = shared_with_children(&a, &ci, &[], Some("qa/"));
    let (first, retried) = (child_of(&ci, 205), child_of(&ci, 310));
    let [lent, again] = [&first, &retried].map(|child| {
        receive(&a, &token, child).unwrap();
        let now = vk_peer::now_secs();
        a.lent(&token, child, now).unwrap().unwrap()
    });
    let space = lent.space();
    assert_eq!(space, space_of(&ci));
    let on = (&space, &[][..]);
    let report = upload(&a, &first, b"r1");
    let op = add("qa/report.xml", &report);
    batch_lent(&a, &lent, &first, on, &[op]).unwrap();
    let (_, record) = a.current(&space).unwrap().unwrap();
    assert_eq!(record.owner.unwrap().pipeline, 100);
    let (p, _) = provenance_at(&a, &space, "qa/report.xml");
    assert_eq!(p.published.unwrap().pipeline, 205, "the job that wrote it");
    assert_eq!(p.owner.unwrap().pipeline, 100);
    let op = replace("qa/report.xml", &upload(&a, &retried, b"r2"));
    batch_lent(&a, &again, &retried, on, &[op]).unwrap();
    assert_eq!(content(&a, &space, "qa/report.xml"), sha(b"r2"));

    // The child cannot add a file that only the parent uploaded.
    let parents = upload(&a, &ci, b"the parent's alone");
    let refused = batch_lent(&a, &lent, &first, on, &[add("qa/theirs", &parents)]);
    assert!(
        matches!(refused, Err(BatchRefused::Incomplete(_))),
        "{refused:?}"
    );
    // Without the share, the child cannot write in the parent's space. With it, the child cannot
    // write in the space of another pipeline.
    let refused = batch(&a, &first, on, &[add("qa/x", &report)]);
    assert!(
        matches!(refused, Err(BatchRefused::Denied { .. })),
        "{refused:?}"
    );
    let other = space_of(&retried);
    let refused = batch_lent(&a, &lent, &first, (&other, &[]), &[add("qa/x", &report)]);
    assert!(
        matches!(refused, Err(BatchRefused::Denied { .. })),
        "{refused:?}"
    );

    // The child publishes as itself, with its own pipeline ID as the order.
    let grants = [grant("release:ci-iso/main/")];
    let ops = [add("main/v1", &report), link("main/latest", "v1")];
    batch_lent(&a, &lent, &first, (&top("ci-iso"), &grants), &ops).unwrap();
    let (p, e) = provenance_at(&a, &top("ci-iso"), "main/latest");
    assert_eq!((p.owner.unwrap().pipeline, e.order), (205, Some(205)));
}

/// What child pipelines add to their parent's space counts against the parent's quota. What each
/// uploads counts against its own quota.
#[test]
fn what_a_child_adds_counts_against_its_parent_s_quota() {
    let a = open_spec("share-child-quota", |s| {
        s.quota.pipeline = super::super::quota::Quota {
            bytes: Some(64),
            entries: None,
        };
    });
    let ci = job(100, "main", false);
    let token = shared_with_children(&a, &ci, &[], Some("qa/"));
    // Each 9-byte file costs the child 18 of its 64 bytes for staging and completion.
    // The parent's space can hold seven such files.
    let add_one = |n: u64| {
        let child = child_of(&ci, 200 + n);
        receive(&a, &token, &child).unwrap();
        let lent = a
            .lent(&token, &child, vk_peer::now_secs())
            .unwrap()
            .unwrap();
        let file = upload(&a, &child, format!("report {n:02}").as_bytes());
        let op = add(&format!("qa/{n}"), &file);
        batch_lent(&a, &lent, &child, (&lent.space(), &[]), &[op])
    };
    for n in 0..7 {
        add_one(n).unwrap();
    }
    match add_one(7) {
        Err(BatchRefused::Quota(why)) => {
            assert!(
                why.starts_with("quota exceeded for the pipeline: 72 bytes, limit 64"),
                "{why}"
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(listing(&a, &space_of(&ci), "qa").len(), 7);
    // The refused child pipeline still has room in its own space.
    let child = child_of(&ci, 207);
    let own = upload(&a, &child, b"mine");
    batch(&a, &child, (&space_of(&child), &[]), &[add("mine", &own)]).unwrap();
}

/// Child pipelines find the images that their parent shares under the same names. Once the images
/// have expired, a pipeline that received them is told so.
#[test]
fn child_pipelines_receive_images() {
    let a = open("share-child-image");
    let s = image_store(&a);
    let ci = job(100, "feature", false);
    let digest = publish(&s, &ci, "box", b"a disk");
    let own = prefix(&ci);
    let images = Images {
        store: &s,
        prefix: &own,
    };
    let what = paths(&["box"]);
    let shared = a.share_with_children(&ci, (&what, Some("reports/")), Some(images));
    let token = shared.unwrap().unwrap().token;
    assert!(token.starts_with("vksci_"), "{token}");
    let now = vk_peer::now_secs();
    for pipeline in [300, 301] {
        let child = child_of(&ci, pipeline);
        receive_with((&a, &s), &token, &child, now).unwrap();
        assert_eq!(
            image_of(&s, &child, "box", "current").as_ref(),
            Some(&digest)
        );
        a.lent(&token, &child, now).unwrap().unwrap();
    }
    let late = now + 8 * 24 * 3600;
    expired(receive_with((&a, &s), &token, &child_of(&ci, 300), late));
    denied(receive_with((&a, &s), &token, &child_of(&ci, 302), late));
}
