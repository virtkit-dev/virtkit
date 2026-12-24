use vk_hub_proto::token::{DirGrant, Trust};

use super::super::batch::tests::{
    add, content, job, link, listing, open, remove, replace, sha, spec_at, top, upload,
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
        ..job(pipeline, "integration/main/fix", false)
    };
    let part = Shares {
        to: vec!["main".into()],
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
        delegation: None,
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
    assert_eq!(shared.target, "main");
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
    };
    let none = share(&ci, Some(&several), &["out"], None);
    assert!(matches!(none, Err(Refused::Invalid(_))), "{none:?}");
    let why = denied(share(&ci, Some(&several), &["out"], Some("stable")));
    assert!(why.contains("stable"), "{why}");
    let to = share(&ci, Some(&several), &["out"], Some("release")).unwrap();
    assert_eq!(to.target, "release");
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
        ("protected branch", on(&|c| c.protected = false)),
        ("protected branch", on(&|c| c.ref_type = Some(RefType::Tag))),
        ("protected branch", on(&|c| c.git_ref = "release".into())),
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
        assert_eq!(sealer, (100, false), "the sealer is the job that shared");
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
    // A grant that trusts only protected pipelines refuses it: the sealer was not protected.
    let protected = [trusting("release:ci-doc/main/", &[Trust::Protected])];
    refused(&to, "ci-doc", &protected, "space:notes");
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
    };
    let w = Writer::Job {
        ci: &to,
        grants: &[],
        delegation: None,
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
        delegation: None,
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
        let noted = |a: &Artifacts| a.noted(&owner_of(&to), &key, now).unwrap();
        let Err(e) = crashed else {
            // Everything is received. Only the write that notes it in the receipt failed: the
            // request succeeds, and the next one notes it.
            crashed.unwrap().unwrap();
            assert!(!noted(&a));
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
