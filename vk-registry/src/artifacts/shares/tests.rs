use vk_hub_proto::token::{DirGrant, Trust};

use super::super::batch::tests::{
    add, content, grant, job, link, listing, open, open_spec, provenance_at, remove, replace, sha,
    spec_at, top, upload,
};
use super::super::batch::{Done, Outcome};
use super::super::durable::log;
use super::super::exports::tests::{put, source_of, trusting};
use super::super::objects::Source;
use super::*;

/// The issuer job of an integration pipeline, and what the hub's rule lets it do.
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

/// `a`'s store opened again, as by a registry just started.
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

/// The token of `out/iso` and `notes`, shared by a new integration pipeline whose space holds
/// more.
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

/// A job shares when the hub's rule names it as the issuer, with a branch the rule has it
/// share with, and only what its own pipeline's space holds.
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
    // Not what the space does not hold, whether or not it holds the rest.
    let (other, _) = source(101);
    for (ci, what) in [
        (&ci, &["out", "gone"][..]),
        (&ci, &["out", "out/gone"]),
        (&other, &["out"]),
    ] {
        let gone = share(ci, Some(&part), what, None);
        assert!(matches!(gone, Err(Refused::Conflict(_))), "{gone:?}");
    }
    // A job its rules have share with several branches names the one, among them.
    let several = Shares {
        to: vec!["main".into(), "release".into()],
    };
    let none = share(&ci, Some(&several), &["out"], None);
    assert!(matches!(none, Err(Refused::Invalid(_))), "{none:?}");
    let why = denied(share(&ci, Some(&several), &["out"], Some("stable")));
    assert!(why.contains("stable"), "{why}");
    let to = share(&ci, Some(&several), &["out"], Some("release")).unwrap();
    assert_eq!(to.target.as_deref(), Some("release"));
    let why = denied(share(&ci, Some(&part), &["out"], Some("release")));
    assert!(why.contains("release"), "{why}");
    // A pipeline holds so many.
    for _ in 2..MAX_PER_PIPELINE {
        share(&ci, Some(&part), &["out"], None).unwrap();
    }
    let more = share(&ci, Some(&part), &["out"], None);
    assert_eq!(more, Err(Refused::TooMany));
    // Refused before anything is sealed, which the pipeline would hold for days.
    let exports = a.root().join("repos/export").join(&ci.gitlab);
    let exports = exports
        .join(ci.project_id.to_string())
        .join(ci.pipeline.to_string());
    let held = std::fs::read_dir(exports).unwrap().count();
    assert_eq!(held, MAX_PER_PIPELINE);
    let later = to.expires + 60;
    assert_eq!(a.sweep_shares(later).unwrap(), MAX_PER_PIPELINE);
}

/// A link may lead anywhere the space goes: what it leads to is shared by its own name.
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
            Err(Refused::Conflict(why)) => assert!(why.contains("a link"), "{what}: {why}"),
            other => panic!("{what}: {other:?}"),
        }
    }
    // A directory is shared with the links in it, and named again with a path below it.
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

/// The pipeline the push starts finds what was shared where it was, as it was, and no other
/// pipeline receives it.
#[test]
fn the_pushed_pipeline_receives_what_was_shared() {
    let a = open("share-receive");
    let token = shared(&a, 100);
    // The space moves on after the share: what it holds does not.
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
        ("another project's", on(&|c| c.project_id = 8)),
        ("protected branch", on(&|c| c.protected = false)),
        ("protected branch", on(&|c| c.ref_type = Some(RefType::Tag))),
        ("protected branch", on(&|c| c.git_ref = "release".into())),
        ("another commit", on(&|c| c.sha = Some("cd".repeat(20)))),
        ("another commit", on(&|c| c.sha = None)),
        ("\"schedule\"", on(&|c| c.source = Some("schedule".into()))),
        (
            "\"parent_pipeline\"",
            on(&|c| c.source = Some("parent_pipeline".into())),
        ),
        ("neither GitLab nor the hub", on(&|c| c.source = None)),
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
    // Any of its jobs, any number of times, also once the share expired; no other pipeline.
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
    // The pipeline has its share: another is refused, and stays another's to receive.
    let second = shared(&a, 101);
    let why = denied(receive(&a, &second, &to));
    assert!(why.contains("another share"), "{why}");
    receive(&a, &second, &target(301)).unwrap();
    // One expired before anybody received it is gone.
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

/// What a pipeline received stays as it was shared, beside what the pipeline itself writes.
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
        // Also as it is.
        add("notes", "space:notes"),
    ] {
        match batch(&a, &to, (&space, &[]), std::slice::from_ref(&op)) {
            Err(BatchRefused::Denied { reason, .. }) => {
                assert!(reason.contains("pipeline 100 shared"), "{op:?}: {reason}")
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

/// A pipeline holding something of its own at a path shared with it receives nothing until it
/// removes it, and the share waits for it.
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
    // The very same content is received all the same, and frozen.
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
    // Likewise when that is all there is to receive.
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

/// A pipeline chooses one share: another it presents is refused, and stays free for the
/// pipeline it is for.
#[test]
fn a_share_refused_for_another_stays_free() {
    let a = open("share-choice");
    let (first, second) = (shared(&a, 100), shared(&a, 101));
    let to = target(300);
    // The first is chosen, though the space cannot take it yet.
    put(&a, &to, &[("notes", b"own")]);
    let refused = receive(&a, &first, &to);
    assert!(matches!(refused, Err(Refused::Conflict(_))), "{refused:?}");
    let why = denied(receive(&a, &second, &to));
    assert!(why.contains("another share"), "{why}");
    receive(&a, &second, &target(301)).unwrap();
    // One lost to another pipeline is no choice: the pipeline may receive the next.
    let third = shared(&a, 102);
    let late = target(302);
    denied(receive(&a, &second, &late));
    receive(&a, &third, &late).unwrap();
    // Two at once: one of them, and the other goes elsewhere.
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

/// What was received is published as promoted, straight from where it is; a copy is the
/// pipeline's own.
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
        assert_eq!(sealer, (100, false), "the sealer, as it was");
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
    // A root that wants more takes only what a protected pipeline sealed.
    let protected = [trusting("release:ci-doc/main/", &[Trust::Protected])];
    refused(&to, "ci-doc", &protected, "space:notes");
    // Not a copy, nor a directory holding more than what was received, nor an export of it.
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
    // Nor what the integration pipeline publishes itself.
    refused(&source(100).0, "ci-iso", &promoted, "space:notes");
    // A path that climbs out of what was received is not what was received.
    refused(&to, "ci-iso", &promoted, "space:out/iso/../log");
    refused(&to, "ci-iso", &promoted, "space:out/iso/../iso/a.iso");
    // No client names a share.
    let named = batch(
        &a,
        &to,
        (&dir, &promoted),
        &[add("main/c", "share:out/iso/a.iso")],
    );
    assert!(named.is_err(), "{named:?}");
}

/// Four pipelines race for one share, two jobs each: both jobs of one pipeline have it.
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

/// A share kept with a field this registry does not know is received by no pipeline; and the
/// row stays as it is, whatever else is shared or swept, until it expires.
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

/// After an interruption at any step, the next request resumes and waits for durable state
/// before replying. Meanwhile no other pipeline can claim the share and this pipeline
/// cannot receive another.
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
        // Each name the cut request gave a file last was synced by it, or is by this one.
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
        // Known durable, it is read without a write from then on.
        receive(&a, &token, &first).unwrap();
        log::start();
        receive(&a, &token, &first).unwrap();
        assert_eq!(log::take(), [], "{cut}");
    }
    // Two rows and a space at least, each staged, renamed and synced.
    assert!(cut > 9, "{cut}");
}

/// A pipeline cut while it learned that another has its share still receives the next one.
#[test]
fn a_choice_cut_before_its_refusal_holds_nothing() {
    use log::Event;
    let a = open("share-lost-choice");
    let (lost, next) = (shared(&a, 100), shared(&a, 101));
    receive(&a, &lost, &target(300)).unwrap();
    let to = target(301);
    log::start();
    // Chosen and synced: the file, its name, its directory.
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

/// A registry taking no writes receives nothing, and reads what was received.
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
    // One it would refuse anyway is not told to come back.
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

/// A share given by a write a power cut undid is another pipeline's to receive.
#[test]
fn a_share_whose_gift_was_lost_is_free() {
    let a = open("share-power-cut");
    let token = shared(&a, 100);
    let file = shares_file(&a, &source(100).0);
    let before = std::fs::read(&file).unwrap();
    let mut cut = 0;
    // Up to the rename of the shares' file, never synced.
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

/// A batch receiving a share changes nothing once it is received.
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

/// Return 503 even for a refusal if the store changed after receipt but before the
/// request finished. The replacement store has no record of that receipt.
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

        // A batch, received for before its body arrives.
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

/// The image store beside `a`'s, empty.
fn image_store(a: &Artifacts) -> crate::Store {
    crate::Store::new(a.root().parent().unwrap().join("images")).unwrap()
}

fn prefix(ci: &CiClaims) -> String {
    format!("{PREFIX}/{}", ci.pipeline)
}

/// Publish an image of one layer, `content`, as job `ci` does: under its tag, then `current`.
/// Its manifest's digest.
fn publish(s: &crate::Store, ci: &CiClaims, name: &str, content: &[u8]) -> String {
    let repository = format!("{}/images/{name}", prefix(ci));
    let layer = s.put_blob(content).unwrap();
    s.record_blob(&repository, &layer[7..]).unwrap();
    let body = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": crate::DEFAULT_MANIFEST_TYPE,
        "layers": [{ "digest": layer, "size": content.len() }],
    });
    let body = body.to_string();
    for tag in [format!("job-{}", ci.job_id), "current".into()] {
        let ctype = crate::DEFAULT_MANIFEST_TYPE;
        (s.put_manifest(&repository, &tag, ctype, body.as_bytes())).unwrap();
    }
    format!("sha256:{}", crate::sha256_hex_raw(body.as_bytes()))
}

/// What `pipeline/<name>` leads to for job `ci`, when its layer is the pipeline's to read too.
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

/// An image shared alone answers under its name in the pipeline receiving it, which cannot
/// change it: that pipeline takes no other share, and no other pipeline takes this one.
#[test]
fn an_image_is_received_under_its_name() {
    let a = open("share-image");
    let s = image_store(&a);
    let (ci, _) = source(100);
    let digest = publish(&s, &ci, "box", b"a disk");
    publish(&s, &ci, "other", b"not shared");
    let shared = share_with((&a, &s), &ci, &["box"]).unwrap();
    assert!(shared.token.starts_with("vksi_"));
    // As it was: what the name leads to later is not shared.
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
    assert!(a.current(&space_of(&to)).unwrap().is_none(), "no file came");
    let own = format!("{}/images/box", prefix(&to));
    assert!(
        s.put_manifest(&own, "current", crate::DEFAULT_MANIFEST_TYPE, b"{}")
            .is_err()
    );

    denied(receive_with((&a, &s), &shared.token, &target(301), now));
    let second = share_with((&a, &s), &ci, &["other"]).unwrap();
    denied(receive_with((&a, &s), &second.token, &to, now));
    receive_with((&a, &s), &second.token, &target(301), now).unwrap();
    // Nor does it share it further.
    let again = CiClaims {
        ref_type: Some(RefType::Branch),
        ..to.clone()
    };
    let refused = share_with((&a, &s), &again, &["box"]).unwrap_err();
    assert!(
        matches!(&refused, Refused::Conflict(why) if why.contains("no further")),
        "{refused:?}"
    );
}

/// Images and files of one share come together, or not at all.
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

    // A file in the way refuses both, and the names of the images are free again.
    let shared = share_with((&a, &s), &ci, &["disk", "iso/"]).unwrap();
    let to = target(301);
    put(&a, &to, &[("iso/a", b"mine")]);
    let refused = receive_with((&a, &s), &shared.token, &to, now).unwrap_err();
    assert!(matches!(refused, Refused::Conflict(_)), "{refused:?}");
    assert_eq!(image_of(&s, &to, "disk", "current"), None);
    let own = publish(&s, &to, "disk", b"mine");
    assert_eq!(image_of(&s, &to, "disk", "current"), Some(own));

    // So does an image of its own.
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
    assert!(!theirs(&to) && theirs(&target(300)), "its blobs neither");

    // An image that cannot be shared seals no file beside it.
    let again = CiClaims {
        ref_type: Some(RefType::Branch),
        ..target(300)
    };
    let refused = share_with((&a, &s), &again, &["disk", "iso/"]).unwrap_err();
    assert!(matches!(refused, Refused::Conflict(_)), "{refused:?}");
    assert!(a.exports_of(&owner_of(&again)).unwrap().is_empty());

    // A name that is both an image and a directory is neither's.
    publish(&s, &ci, "box", b"a disk");
    let both = share_with((&a, &s), &ci, &["box"]).unwrap_err();
    assert!(
        matches!(&both, Refused::Invalid(why) if why.contains("both")),
        "{both:?}"
    );
    share_with((&a, &s), &ci, &["box/x"]).unwrap();
    // One that is no image is a file, or nothing.
    let files = share_with((&a, &s), &ci, &["notes"]).unwrap();
    assert!(files.token.starts_with("vks_"));
    assert!(share_with((&a, &s), &ci, &["nothing"]).is_err());
}

/// A reception of images and files cut anywhere is completed by the next request, by a
/// registry started since too, and no other share takes its place.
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
        let Err(e) = crashed else {
            crashed.unwrap().unwrap();
            break;
        };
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
        // Known durable, it is read without a write from then on.
        receive_with((&a, &s), &shared.token, &to, now).unwrap();
        log::start();
        receive_with((&a, &s), &shared.token, &to, now).unwrap();
        assert_eq!(log::take(), [], "{cut}");
    }
    assert!(cut > 15 && halfway > 0, "{cut} {halfway}");
}

/// Presenting the token renews the seven-day lifetime at most once a day.
/// After expiry the registry tells the pipeline that the images are gone.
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
    let why = denied(receive_with((&a, &s), &shared.token, &to, later + 7 * DAY));
    assert!(why.contains("expired"), "{why}");
}

/// A job of a pipeline of `ci`'s ref and commit that a trigger job starts.
fn child_of(ci: &CiClaims, pipeline: u64) -> CiClaims {
    CiClaims {
        source: Some("parent_pipeline".into()),
        pipeline,
        job_id: pipeline * 10,
        ..ci.clone()
    }
}

/// The token of `what` of `ci`'s pipeline, shared with its children, which write `write`.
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

/// Each trigger retry starts a new child that can read its own copy of the same share,
/// up to the recipient limit. Other pipelines cannot receive it.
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

    let refused = |to: CiClaims, says: &str| {
        let why = denied(receive(&a, &token, &to));
        assert!(why.contains(says), "{why}");
        assert!(a.current(&space_of(&to)).unwrap().is_none(), "{says}");
    };
    let child = |pipeline| child_of(&ci, pipeline);
    refused(
        CiClaims {
            source: Some("push".into()),
            ..child(200)
        },
        "push",
    );
    refused(
        CiClaims {
            source: None,
            ..child(200)
        },
        "nor the hub said",
    );
    refused(
        CiClaims {
            git_ref: "main".into(),
            ..child(200)
        },
        "feature",
    );
    refused(
        CiClaims {
            ref_type: Some(RefType::Tag),
            ..child(200)
        },
        "feature",
    );
    refused(
        CiClaims {
            sha: Some("cd".repeat(20)),
            ..child(200)
        },
        "another commit",
    );
    refused(
        CiClaims {
            project_id: 8,
            ..child(200)
        },
        "another project",
    );
    denied(receive(&a, &token, &child(100)));

    for pipeline in 0..MAX_CHILDREN as u64 {
        for _ in 0..2 {
            receive(&a, &token, &child(300 + pipeline)).unwrap();
        }
        let space = space_of(&child(300 + pipeline));
        assert_eq!(content(&a, &space, "out/a.iso"), sha(b"the image"));
        assert_eq!(listing(&a, &space, ""), ["out"]);
    }
    refused(child(400), "received this share already");
    receive(&a, &token, &child(300)).unwrap();

    // It reads them, and writes its own files beside; and takes one share.
    let first = child(300);
    let own = |path: &str| add(path, &upload(&a, &first, b"own"));
    let write = |op: Op| batch(&a, &first, (&space_of(&first), &[]), &[op]);
    assert!(matches!(
        write(own("out/b")),
        Err(BatchRefused::Denied { .. })
    ));
    write(own("mine")).unwrap();
    let second = shared_with_children(&a, &ci, &["log"], None);
    denied(receive(&a, &second, &first));
    // Nothing lets it write its parent's.
    let now = vk_peer::now_secs();
    denied(a.lent(&token, &first, now).unwrap());
}

/// What a child received is not promoted: it publishes from it as its parent does.
#[test]
fn what_a_parent_shares_is_not_promoted() {
    let a = open("share-child-publish");
    let token = shared(&a, 90);
    // A pipeline that received a promoted share shares it with its child.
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

/// A share lets child pipelines write one path of their parent's space, as the parent, for as
/// long as it lasts; it may share nothing else.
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
    let write = |op: Op| {
        let w = Writer::Job {
            ci: &child,
            grants: &[],
            lent: Some(&lent),
            receiving: None,
        };
        a.apply(&lent.space(), "", &[op], &w, None).unwrap()
    };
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
    assert_eq!(listing(&a, &space_of(&ci), "reports"), ["unit"]);
    assert_eq!(lent.parent, owner_of(&ci));

    // One share a pipeline, though this one left nothing in its space.
    let second = shared_with_children(&a, &ci, &["out/a"], None);
    denied(receive(&a, &second, &child));
    // It lends nothing past its end, and the child's jobs still present it: to a registry
    // started since, taking no writes.
    let past = now + exports::EXPORT_TTL + 60;
    let a = reopened(a);
    denied(a.lent(&token, &child, past).unwrap());
    let ask = |token: &str, ci: &CiClaims, at, writes| {
        let source = ci.source.as_deref();
        a.receive(token, (ci, source), None, (at, writes)).unwrap()
    };
    let present = |token: &str, ci: &CiClaims, at| ask(token, ci, at, false);
    for at in [now, past] {
        present(&token, &child, at).unwrap();
        denied(present(&second, &child, at));
    }
    assert_eq!(present(&token, &other, now), Err(Refused::ReadOnly));
    denied(present(&token, &other, past));
    // For a week past the last job that did.
    ask(&token, &child, past, true).unwrap();
    present(&token, &child, now + SPACE_TTL + 60).unwrap();
    denied(present(&token, &child, past + SPACE_TTL + 60));

    for no in ["", "../x", "a/*/b"] {
        let refused = a.share_with_children(&ci, (&[], Some(no)), None).unwrap();
        assert!(
            matches!(refused, Err(Refused::Invalid(_))),
            "{no:?}: {refused:?}"
        );
    }
    let nothing = a.share_with_children(&ci, (&[], None), None).unwrap();
    assert!(matches!(nothing, Err(Refused::Invalid(_))), "{nothing:?}");
    // A share with a pushed pipeline lends nothing, whatever its token is called.
    let pushed = shared(&a, 90).replacen("vks_", "vksc_", 1);
    denied(a.lent(&pushed, &child, now).unwrap());
    denied(receive(&a, &pushed, &other));
}

/// What a parent lends ends no later than its space did, and holds nothing it received.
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
    let write = |op: Op| {
        let w = Writer::Job {
            ci: &child,
            grants: &[],
            lent: Some(&lent),
            receiving: None,
        };
        a.apply(&lent.space(), "", &[op], &w, None).unwrap()
    };
    let file = upload(&a, &child, b"theirs");
    for op in [add("out/iso/a.iso", &file), remove("out/iso")] {
        let refused = write(op);
        assert!(
            matches!(refused, Err(BatchRefused::Denied { .. })),
            "{refused:?}"
        );
    }
    write(add("out/new", &file)).unwrap();

    let ends = |ci: &CiClaims| {
        let shared = a.share_with_children(ci, (&[], Some("out/")), None);
        shared.unwrap().unwrap().expires
    };
    assert!(ends(&job(101, "feature", false)) >= now + exports::EXPORT_TTL);
    let short = job(102, "feature", false);
    let soon = now + 3600;
    let txn = a.begin(&space_of(&short)).unwrap();
    let tree = super::super::objects::tree(Vec::new()).unwrap();
    let tree = txn.put_tree(&tree).unwrap();
    txn.commit(&tree, Retention::Expires(soon), None, false, now)
        .unwrap();
    assert_eq!(ends(&short), soon);
}

/// A tag's pipeline shares with its children, and one trusted for less than a protected ref
/// passes that on.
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

/// A batch of `ci` on `dir`, with the path `lent` to it.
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

/// What a child writes in its parent's space is the parent's, so the child of a trigger job run
/// again goes on where the first stopped. Elsewhere a child writes as itself.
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
    assert_eq!(p.published.unwrap().pipeline, 205, "the child is on record");
    assert_eq!(p.owner.unwrap().pipeline, 100);
    let op = replace("qa/report.xml", &upload(&a, &retried, b"r2"));
    batch_lent(&a, &again, &retried, on, &[op]).unwrap();
    assert_eq!(content(&a, &space, "qa/report.xml"), sha(b"r2"));

    // Nothing the parent staged or completed is the child's to add.
    let parents = upload(&a, &ci, b"the parent's alone");
    let refused = batch_lent(&a, &lent, &first, on, &[add("qa/theirs", &parents)]);
    assert!(
        matches!(refused, Err(BatchRefused::Incomplete(_))),
        "{refused:?}"
    );
    // The parent's space takes nothing without the share, and the share opens no other.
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

    // A publication is the child's own, in its own order.
    let grants = [grant("release:ci-iso/main/")];
    let ops = [add("main/v1", &report), link("main/latest", "v1")];
    batch_lent(&a, &lent, &first, (&top("ci-iso"), &grants), &ops).unwrap();
    let (p, e) = provenance_at(&a, &top("ci-iso"), "main/latest");
    assert_eq!((p.owner.unwrap().pipeline, e.order), (205, Some(205)));
}

/// What children add to their parent's space counts against its quota; what each uploads for
/// it, against its own.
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
    // The children's own pipelines have room still, the refused one's too.
    let child = child_of(&ci, 207);
    let own = upload(&a, &child, b"mine");
    batch(&a, &child, (&space_of(&child), &[]), &[add("mine", &own)]).unwrap();
}

/// Children run the images their parent shares, by the same names.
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
}
