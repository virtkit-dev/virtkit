//! `/browse`: read-only, human-facing pages over the same [`Store`] the OCI API serves
//! — a repo list, a repo's tag list, and one manifest's detail (with links to the
//! existing `/v2/<name>/blobs/<digest>` GET for the actual bytes; this module renders
//! HTML, it does not re-serve content).
//!
//! Reached only in accounts mode and only with a resolved principal — `route`'s caller
//! enforces both, and refuses the path outright in shared-secret mode. This is the one
//! surface that *enumerates* repository names, so on top of that gate every page here
//! filters by [`crate::accounts::authorize`]: a principal sees only the repositories it
//! may read, and one it may not read is answered as absent rather than as forbidden.
//!
//! Reference disambiguation reuses the OCI API's own marker instead of inventing one:
//! `/browse/<name>` lists tags, `/browse/<name>/manifests/<reference>` is the detail
//! page — the same `/manifests/` split `route`'s `/v2/` handling already relies on. A
//! repository name with a `manifests` component is the one ambiguous case — the split
//! takes the last one — and it is ambiguous on `/v2/` in exactly the same way.

use std::borrow::Cow;

use anyhow::Result;
use hyper::{Response, StatusCode};

use crate::accounts::{Action, Db, MAX_CAPTION_LEN, authorize};
use crate::html::{self, Section, page, respond};
use crate::{
    Authz, Body, Store, accounts, html_escape, human_bytes, is_blob_hex, manifest_descriptors,
    valid_digest, valid_name, valid_reference,
};

/// Ceiling on the rows any one table here renders, and the reason is the same for all
/// three: no table's length is this server's to decide. A repository count and a tag count
/// are whatever has been pushed — and a rendered repository row costs a `read_dir` for its
/// tag count on top — while a manifest's descriptor count is just a number in pushed JSON,
/// which the manifest PUT does not bound at all. One row per entry would let a push choose
/// how much HTML every later GET of that page builds. Truncate and say so.
const MAX_ROWS: usize = 500;

/// `rest` is the path with its `/browse` prefix already stripped — taking it that way puts
/// "this is a browse path" in the signature instead of in a runtime check the sole caller
/// has already made.
///
/// The content gate (`readable_through`) takes the caller's `Authz` rather than rebuilding
/// one from `principal`: the route that reaches this module has already decided what this
/// caller may read, and a second copy of that decision is a second thing to keep in step.
/// `principal` stays because the pages render the identity it names, and because the
/// per-page `Read` checks predate `Authz` and still go through `accounts::authorize`.
pub(crate) fn route(
    store: &Store,
    db: &Db,
    rest: &str,
    authz: &Authz<'_>,
    principal: &accounts::Principal,
    csrf: Option<&str>,
) -> Result<Response<Body>> {
    let rest = rest.trim_start_matches('/');
    if rest.is_empty() {
        return repo_list(store, principal, csrf);
    }
    if let Some(idx) = rest.rfind("/manifests/") {
        let name = &rest[..idx];
        let reference = &rest[idx + "/manifests/".len()..];
        return manifest_detail(store, name, reference, authz, principal, csrf);
    }
    tag_list(store, db, rest, principal, csrf)
}

fn repo_list(
    store: &Store,
    principal: &accounts::Principal,
    csrf: Option<&str>,
) -> Result<Response<Body>> {
    // Built from the repo directories and their tags, not from `Store::stats()`: stats
    // walks every blob and parses every manifest in the store under the shared store
    // lock, which is a whole-store scan per page load and contention against a `gc`.
    // A listing needs the names and how many tags each has — which is still a bounded walk
    // of `repos/` plus one `read_dir` per rendered row, hence [`MAX_ROWS`].
    //
    // Filtered to what this principal may read: the listing is the only place a
    // repository name is enumerated, so an API key scoped to one team must not learn the
    // others exist from it.
    let mut repos: Vec<String> = store
        .repo_names()
        .into_iter()
        .filter(|name| authorize(principal, Action::Read, name))
        .collect();
    repos.sort();
    // After the scope filter, so the cap counts rows this caller may actually see.
    let total = repos.len();
    let mut rows = String::new();
    for name in repos.iter().take(MAX_ROWS) {
        let tags = store.list_tags(name);
        rows.push_str(&format!(
            "<tr><td><a href=\"/browse/{href}\">{name}</a></td><td>{count}</td>\
             <td>{last}</td></tr>\n",
            href = html_escape(name),
            name = html_escape(name),
            count = tags.len(),
            // The tags are sorted, so this is the last one alphabetically — which is not
            // the newest (`v9` sorts after `v10`), and the column does not claim to be.
            last = tags.last().map(|t| html_escape(t)).unwrap_or_default(),
        ));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=\"3\"><em>no repositories yet</em></td></tr>\n".to_string();
    }
    if total > MAX_ROWS {
        rows.push_str(&format!(
            "<tr><td colspan=\"3\"><em>{} more not shown</em></td></tr>\n",
            total - MAX_ROWS
        ));
    }
    Ok(respond(
        StatusCode::OK,
        &page(
            "Repositories",
            Some(Section::Browse),
            principal,
            csrf,
            &format!(
                "<h1>Repositories</h1>\n\
             <table><tr><th>Name</th><th>Tags</th><th>Last tag</th></tr>\n{rows}</table>"
            ),
        ),
    ))
}

/// The namespace half of a content key — a tag of the form `<namespace>-<64 lowercase
/// hex>`, whose hash half is what makes it a content key rather than a tag that merely has
/// a hyphen in it: `snap-latest` is somebody's release, not a cache entry. The split is at
/// the *first* hyphen, so a namespace is one word: `my-app-<hex>` is nobody's content key.
/// Lowercase-only, via the same [`is_blob_hex`] a blob name must satisfy, because that is
/// the only hex any writer in this workspace emits (`vk-run`'s `build::Ns::key`) — an
/// uppercase look-alike is a tag someone chose. `vk`'s own cache tags may also carry their
/// generation between the two halves ([`crate::BuildCacheTag`]).
fn cache_namespace(tag: &str) -> Option<&str> {
    if let Some(t) = crate::BuildCacheTag::parse(tag) {
        return Some(t.kind.label());
    }
    let (namespace, hex) = tag.split_once('-')?;
    if namespace.is_empty() || !is_blob_hex(hex) {
        return None;
    }
    Some(namespace)
}

/// What a tag says it is, for the `Kind` column — or `None` for an ordinary tag, which is
/// a name someone chose and needs no gloss.
///
/// A content key's name is decided by its content, so it is nobody's idea of a version.
/// The three kinds virtkit's build cache writes are spelled out (see
/// [`crate::BuildCacheTag`]), because a page of bare hashes is
/// the one listing here that tells a reader nothing at all — the rest of the crate already
/// knows what a `vk` bundle is, so a display label for its cache is no new coupling. An
/// unrecognised namespace still gets the generic gloss rather than nothing: the shape is
/// the claim being made, and the tag itself shows which namespace.
fn tag_kind(tag: &str) -> Option<&'static str> {
    Some(match cache_namespace(tag)? {
        "snap" => "instruction snapshot",
        "base" => "base image filesystem",
        "stage" => "completed stage",
        _ => "content-addressed entry",
    })
}

/// The caption a repository gets when nobody has written one: what this server can work out about
/// it, which today is one case.
fn default_caption(name: &str, tags: &[String]) -> &'static str {
    if !tags.is_empty()
        && name.rsplit('/').next() == Some(crate::BUILD_CACHE_REPO)
        && tags
            .iter()
            .all(|t| matches!(cache_namespace(t), Some("snap" | "base" | "stage")))
    {
        "<p>virtkit's build cache: each tag is a hash of the build that produced it, not \
         a version anyone chose. <code>vk-registry gc</code> reclaims the idle ones.</p>\n"
    } else {
        ""
    }
}

fn tag_list(
    store: &Store,
    db: &Db,
    name: &str,
    principal: &accounts::Principal,
    csrf: Option<&str>,
) -> Result<Response<Body>> {
    // Out of scope reads as absent, not as forbidden: a 403 would confirm the repository
    // exists to someone who may not know that.
    if !valid_name(name) || !authorize(principal, Action::Read, name) {
        return Ok(not_found(principal, csrf));
    }
    let tags = store.list_tags(name);
    // The column is only drawn where something is in it: a repository of names someone
    // chose would otherwise gain a header and a column of blanks for a gloss none of its
    // tags can carry.
    let shown = tags.get(..MAX_ROWS).unwrap_or(&tags);
    let kinds = shown.iter().any(|t| tag_kind(t).is_some());
    // Each shown tag's own on-disk size, and the repository total (blobs shared between
    // tags counted once) for the summary line. Read without bumping any tag's mtime, so
    // opening this page never renews the gc retention a resolve would.
    let (sizes, total) = store.repo_size_report(name, shown);
    // The delete control is a CSRF-carrying POST an admin session may make — the exact gate
    // `tags::route` enforces, so the button appears only where the POST would be accepted: not
    // under `held/`, where only the registry writes.
    // `None` leaves the whole column out.
    let delete_token = match (principal, csrf) {
        (accounts::Principal::Session(_), Some(token))
            if authorize(principal, Action::Write, name) && !crate::held::is_held(name) =>
        {
            Some(token)
        }
        _ => None,
    };
    let mut rows = String::new();
    for (i, t) in shown.iter().enumerate() {
        let kind = match tag_kind(t) {
            // A static label, so no escaping is owed — but it goes through the same
            // helper as everything else here rather than resting on that.
            Some(k) => format!("<td>{}</td>", html_escape(k)),
            None if kinds => "<td></td>".to_string(),
            None => String::new(),
        };
        // A tag whose manifest is not readable (removed mid-gc, or corrupt) is an em dash,
        // not `0 B` — that is a real and different answer.
        let size = match sizes.get(i).copied().flatten() {
            Some(n) => human_bytes(n),
            None => "&mdash;".to_string(),
        };
        let delete = match delete_token {
            Some(token) => format!(
                "<td><form method=\"post\" action=\"/settings/tags/delete\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
                 <input type=\"hidden\" name=\"repo\" value=\"{repo}\">\
                 <input type=\"hidden\" name=\"tag\" value=\"{tag}\">\
                 <button type=\"submit\" class=\"danger\">Delete</button></form></td>",
                csrf = html_escape(token),
                repo = html_escape(name),
                tag = html_escape(t),
            ),
            None => String::new(),
        };
        rows.push_str(&format!(
            "<tr><td><a href=\"/browse/{name}/manifests/{tag}\">{tag}</a></td>\
             {kind}<td>{size}</td>{delete}</tr>\n",
            name = html_escape(name),
            tag = html_escape(t),
        ));
    }
    // Tag, [Kind,] Size, [Delete].
    let columns = 2 + kinds as usize + delete_token.is_some() as usize;
    if rows.is_empty() {
        rows = format!("<tr><td colspan=\"{columns}\"><em>no tags</em></td></tr>\n");
    }
    if tags.len() > MAX_ROWS {
        rows.push_str(&format!(
            "<tr><td colspan=\"{columns}\"><em>{} more not shown</em></td></tr>\n",
            tags.len() - MAX_ROWS
        ));
    }
    let mut header = String::from("<th>Tag</th>");
    if kinds {
        header.push_str("<th>Kind</th>");
    }
    header.push_str("<th>Size</th>");
    if delete_token.is_some() {
        header.push_str("<th></th>");
    }
    // What an admin wrote about this repository, if anyone has. Not worth failing the
    // page over: a caption is the one thing on it that is nobody's data.
    let stored = match db.repo_caption(name) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vk-registry: reading a repository caption: {e:#}");
            None
        }
    };
    // A stored caption is plain text (`accounts::validate_caption`) and is escaped; the built-in
    // one below is this module's own markup and is not. The stored one wins, including over the
    // built-in — an admin who disagrees with what this server worked out about a repository is
    // right by definition, and clearing the box puts the built-in back.
    let caption: Cow<'_, str> = match &stored {
        Some(text) => format!("<p>{}</p>\n", html_escape(text)).into(),
        None => default_caption(name, &tags).into(),
    };
    // Editing lives on the page the caption is on, because that is where a person is when they know
    // what it should say — but `/browse` answers GET and HEAD only, so the form posts to
    // `/settings/captions`, which redirects back here. Rendered only for the session that may
    // actually save it: an API key holder and a plain session are shown the caption, not a box that
    // would be refused (`captions::route` still checks).
    let edit = match (principal, csrf) {
        // The same `authorize` question `captions::route` asks, so the box appears exactly
        // where the POST would be accepted — and only for a session, since that route takes
        // no API key however it is scoped.
        (accounts::Principal::Session(_), Some(token))
            if authorize(principal, Action::Write, name) =>
        {
            format!(
                "<form method=\"post\" action=\"/settings/captions\">\n\
             <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\n\
             <input type=\"hidden\" name=\"repo\" value=\"{repo}\">\n\
             <label>Caption <input name=\"caption\" maxlength=\"{MAX_CAPTION_LEN}\" \
             value=\"{current}\" placeholder=\"what this repository holds\"></label>\n\
             <button type=\"submit\" class=\"primary\">Save</button>\n\
             <p>Shown to everyone who can read this repository. \
             Empty restores the default.</p>\n\
             </form>\n",
                csrf = html_escape(token),
                repo = html_escape(name),
                current = html_escape(stored.as_deref().unwrap_or_default()),
            )
        }
        _ => String::new(),
    };
    // The on-disk total: deduped, so shared blobs are counted once — it does not equal the
    // sum of the per-tag column. Both the size and the count are over the shown rows, which
    // are the whole repository unless the "more not shown" note above says otherwise, so the
    // two never disagree.
    let summary = format!(
        "<p>{size} on disk across {count} tag{plural}.</p>\n",
        size = human_bytes(total),
        count = shown.len(),
        plural = if shown.len() == 1 { "" } else { "s" },
    );
    Ok(respond(
        StatusCode::OK,
        &page(
            name,
            Some(Section::Browse),
            principal,
            csrf,
            &format!(
                "<p><a href=\"/browse\">&larr; repositories</a></p>\n\
             <h1>{name}</h1>\n{caption}{summary}{edit}\
             <table><tr>{header}</tr>\n{rows}</table>",
                name = html_escape(name)
            ),
        ),
    ))
}

fn manifest_detail(
    store: &Store,
    name: &str,
    reference: &str,
    authz: &Authz<'_>,
    principal: &accounts::Principal,
    csrf: Option<&str>,
) -> Result<Response<Body>> {
    if !valid_name(name) || !valid_reference(reference) || !authorize(principal, Action::Read, name)
    {
        return Ok(not_found(principal, csrf));
    }
    // A digest reference is not scoped by the repository in the URL — this page renders a
    // manifest's layer digests, so without the same gate `/v2/` applies it would be the way
    // to enumerate another repository's content. A tag lives in the repository and needs no
    // check.
    if let Some(hex) = reference.strip_prefix("sha256:")
        && !crate::readable_through(authz, store, name, hex)
    {
        return Ok(not_found(principal, csrf));
    }
    // Note that this bumps the tag's mtime, which is the "last used" record `Store::gc`
    // keys tag retention on — so browsing a tag keeps it alive, the same as pulling it.
    // Deliberate (a tag someone is looking at is in use) but worth knowing: a crawler
    // pointed at `/browse` would hold every tag it visits.
    //
    // A browser gets a page, not the OCI JSON error envelope with an error chain in it.
    let found = match store.get_manifest(name, reference) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("vk-registry: reading {name}@{reference}: {e:#}");
            return Ok(html::error(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(principal),
                csrf,
                "Could not read that manifest",
                "The store could not be read. Try again, or ask an operator to look at \
                 the server log.",
            ));
        }
    };
    let Some((digest, data, ctype)) = found else {
        return Ok(not_found(principal, csrf));
    };
    // Not `unwrap_or(Null)`: that renders "no referenced blobs", which is what a valid
    // manifest with no blobs also renders — one that will not parse must not be
    // indistinguishable from an intact one, and nobody would see it in the log either.
    // Pushes reject malformed JSON; only damaged or older stores contain it.
    let manifest: serde_json::Value = match serde_json::from_slice(&data) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("vk-registry: {name}@{reference} is not parseable JSON: {e:#}");
            return Ok(html::error(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some(principal),
                csrf,
                "Could not read that manifest",
                "The stored manifest is not readable. Ask an operator to look at the \
                 server log.",
            ));
        }
    };
    let descriptors = manifest_descriptors(&manifest);
    let described = descriptors.len();
    let mut blob_rows = String::new();
    for (label, desc) in descriptors.into_iter().take(MAX_ROWS) {
        let raw_digest = desc.get("digest").and_then(|v| v.as_str()).unwrap_or("");
        let size = desc.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        let media_type = desc.get("mediaType").and_then(|v| v.as_str()).unwrap_or("");
        // A descriptor's digest is whatever the pushed manifest says. Escaping keeps it
        // from breaking out of the attribute, but a link still has to point at a blob:
        // `../../../v2/other/blobs/…` would be a same-origin link to somewhere else.
        // Anything that is not a digest renders as inert text.
        let cell = if valid_digest(raw_digest) {
            format!(
                "<a href=\"/v2/{name}/blobs/{digest}\">{digest}</a>",
                name = html_escape(name),
                digest = html_escape(raw_digest),
            )
        } else {
            format!("<code>{}</code>", html_escape(raw_digest))
        };
        blob_rows.push_str(&format!(
            "<tr><td>{label}</td><td>{cell}</td><td>{size}</td><td>{media_type}</td></tr>\n",
            size = human_bytes(size),
            media_type = html_escape(media_type),
        ));
    }
    if blob_rows.is_empty() {
        // An image index has no config/layers of its own: its children are another level
        // of manifests, which the rest of the crate also handles as a distinct case.
        let children = manifest
            .pointer("/manifests")
            .and_then(|m| m.as_array())
            .map(|m| m.len());
        blob_rows = match children {
            Some(n) => format!(
                "<tr><td colspan=\"4\"><em>image index, {n} child manifest(s)</em></td></tr>\n"
            ),
            None => "<tr><td colspan=\"4\"><em>no referenced blobs</em></td></tr>\n".to_string(),
        };
    }
    if described > MAX_ROWS {
        blob_rows.push_str(&format!(
            "<tr><td colspan=\"4\"><em>{} more not shown</em></td></tr>\n",
            described - MAX_ROWS
        ));
    }
    Ok(respond(
        StatusCode::OK,
        &page(
            &format!("{name}@{reference}"),
            Some(Section::Browse),
            principal,
            csrf,
            &format!(
                "<p><a href=\"/browse\">&larr; repositories</a> / <a href=\"/browse/{name}\">{name}</a></p>\n\
             <h1>{reference}</h1>\n\
             <p>digest: <code>{digest}</code> &middot; content-type: <code>{ctype}</code></p>\n\
             <table><tr><th></th><th>Digest</th><th>Size</th><th>Media type</th></tr>\n{blob_rows}</table>",
                name = html_escape(name),
                reference = html_escape(reference),
                digest = html_escape(&digest),
                ctype = html_escape(&ctype),
            ),
        ),
    ))
}

/// A 404 a person can read, keeping the page chrome — which for a session carries a link
/// back to the listing, and for an API key carries only who it is: a machine credential is
/// not going to navigate.
fn not_found(principal: &accounts::Principal, csrf: Option<&str>) -> Response<Body> {
    html::error(
        StatusCode::NOT_FOUND,
        Some(principal),
        csrf,
        "Not found",
        "No such repository or reference.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn session(name: &str) -> accounts::Principal {
        accounts::Principal::Session(accounts::User {
            id: "https://issuer\u{1f}sub-1".to_string(),
            oidc_issuer: "https://issuer".to_string(),
            oidc_subject: "sub-1".to_string(),
            email: None,
            display_name: Some(name.to_string()),
            is_admin: false,
            created_at: std::time::SystemTime::UNIX_EPOCH,
            last_login_at: std::time::SystemTime::UNIX_EPOCH,
        })
    }

    fn admin_session(name: &str) -> accounts::Principal {
        let accounts::Principal::Session(mut u) = session(name) else {
            unreachable!()
        };
        u.is_admin = true;
        accounts::Principal::Session(u)
    }

    async fn body_text(res: Response<Body>) -> String {
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    }

    const MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

    /// [`route`] by the URL a page is reached at, stripped the way `route`'s caller strips
    /// it — so a test names the URL it means rather than the remainder — and with the
    /// `Authz` that caller would have built: a session may read every repository, which is
    /// what `/browse` is for.
    /// Against a db of this call's own: most pages here read no caption, so a test that
    /// does not care about one should not have to carry a db to say so.
    fn page_at(
        store: &Store,
        path: &str,
        principal: &accounts::Principal,
        csrf: Option<&str>,
    ) -> Result<Response<Body>> {
        page_at_db(store, &Db::open_memory().unwrap(), path, principal, csrf)
    }

    fn page_at_db(
        store: &Store,
        db: &Db,
        path: &str,
        principal: &accounts::Principal,
        csrf: Option<&str>,
    ) -> Result<Response<Body>> {
        let rest = path
            .strip_prefix("/browse")
            .expect("a /browse path")
            .trim_start_matches('/');
        route(
            store,
            db,
            rest,
            &Authz::Accounts(principal),
            principal,
            csrf,
        )
    }

    fn store_in(tag: &str) -> (std::path::PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("vk-browse-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone()).unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn repo_list_renders_an_empty_store() {
        let (dir, store) = store_in("empty");
        let res = page_at(&store, "/browse", &session("Alice"), Some("csrf-token")).unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = body_text(res).await;
        assert!(html.contains("no repositories yet"), "{html}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tag_list_rejects_a_traversal_attempt() {
        let (dir, store) = store_in("trav");
        let res = page_at(
            &store,
            "/browse/../../etc",
            &session("Alice"),
            Some("csrf-token"),
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every page carries the headers that keep an authenticated inventory listing from
    /// being cached, sniffed, framed, or leaked through a referrer.
    #[test]
    fn every_page_carries_its_security_headers() {
        let (dir, store) = store_in("headers");
        for path in ["/browse", "/browse/nope", "/browse/a/manifests/b"] {
            let res = page_at(&store, path, &session("Alice"), Some("csrf-token")).unwrap();
            let h = res.headers();
            assert_eq!(
                h.get(hyper::header::CONTENT_TYPE).unwrap(),
                "text/html; charset=utf-8",
                "{path}"
            );
            assert_eq!(h.get(hyper::header::CACHE_CONTROL).unwrap(), "no-store");
            assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
            assert_eq!(h.get("referrer-policy").unwrap(), "no-referrer");
            assert_eq!(
                h.get("content-security-policy").unwrap(),
                crate::html::CSP,
                "{path}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn manifest_detail_round_trips_a_pushed_manifest() {
        let (dir, store) = store_in("detail");
        let cfg_digest = store.put_blob(b"config bytes").unwrap();
        let manifest = serde_json::json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"digest": cfg_digest, "size": 12, "mediaType": "application/vnd.oci.image.config.v1+json"},
            "layers": []
        });
        store
            .put_manifest(
                "team-a/app",
                "v1",
                "application/vnd.oci.image.manifest.v1+json",
                &serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();

        let list = page_at(&store, "/browse", &session("Alice"), Some("csrf-token")).unwrap();
        assert_eq!(list.status(), StatusCode::OK);
        let listing = body_text(list).await;
        assert!(listing.contains("/browse/team-a/app"), "{listing}");

        let tags = page_at(
            &store,
            "/browse/team-a/app",
            &session("Alice"),
            Some("csrf-token"),
        )
        .unwrap();
        assert_eq!(tags.status(), StatusCode::OK);

        let detail = page_at(
            &store,
            "/browse/team-a/app/manifests/v1",
            &session("Alice"),
            Some("csrf-token"),
        )
        .unwrap();
        assert_eq!(detail.status(), StatusCode::OK);
        let html = body_text(detail).await;
        assert!(
            html.contains(&format!("/v2/team-a/app/blobs/{cfg_digest}")),
            "{html}"
        );

        let missing = page_at(
            &store,
            "/browse/team-a/app/manifests/nope",
            &session("Alice"),
            Some("csrf-token"),
        )
        .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A descriptor's digest comes from pushed manifest JSON, so it is not trusted to be
    /// a digest at all: it must not become a link to somewhere else on this origin, and
    /// it must not break out of the attribute.
    #[tokio::test]
    async fn a_descriptor_digest_is_never_trusted_as_a_link() {
        let (dir, store) = store_in("digest");
        let manifest = serde_json::json!({
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "digest": "../../../v2/other/blobs/sha256:aaa",
                "size": 1,
                "mediaType": "application/vnd.oci.image.config.v1+json",
            },
            "layers": [{
                "digest": "sha256:\"><script>alert(1)</script>",
                "size": 2,
                "mediaType": "text/plain",
            }],
        });
        // A pusher's manifest is refused for such digests; an upstream's is kept as it came.
        store
            .put_relayed_manifest(
                "team-a/app",
                "v1",
                "application/vnd.oci.image.manifest.v1+json",
                &serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        let html = body_text(
            page_at(
                &store,
                "/browse/team-a/app/manifests/v1",
                &session("A"),
                Some("csrf-token"),
            )
            .unwrap(),
        )
        .await;
        assert!(!html.contains("href=\"/v2/team-a/app/blobs/../"), "{html}");
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("&lt;script&gt;"), "{html}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An image index has no config or layers; say so rather than render a blank table.
    #[tokio::test]
    async fn an_image_index_says_what_it_is() {
        let (dir, store) = store_in("index");
        let index = serde_json::json!({
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {"digest": "sha256:aa", "size": 1},
                {"digest": "sha256:bb", "size": 2},
            ],
        });
        store
            .put_relayed_manifest(
                "team-a/multi",
                "v1",
                "application/vnd.oci.image.index.v1+json",
                &serde_json::to_vec(&index).unwrap(),
            )
            .unwrap();
        let html = body_text(
            page_at(
                &store,
                "/browse/team-a/multi/manifests/v1",
                &session("A"),
                Some("csrf-token"),
            )
            .unwrap(),
        )
        .await;
        assert!(html.contains("image index, 2 child manifest(s)"), "{html}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Repository names come off the filesystem and tag names come from a pusher, so
    /// both reach the page as text. `valid_name`/`valid_reference` already exclude the
    /// characters that would matter, which is exactly why a directory that is *not* a
    /// valid repository must not be rendered as one at all.
    #[tokio::test]
    async fn only_valid_repo_names_are_listed_and_they_reach_the_page_as_text() {
        let (dir, store) = store_in("names");
        store
            .put_manifest("team-a/app", "v1.0_x-y", MANIFEST_TYPE, b"{}")
            .unwrap();
        // a directory in `repos/` that this store would never have written
        let planted = dir.join("repos").join("<script>").join("tags");
        std::fs::create_dir_all(&planted).unwrap();
        std::fs::write(planted.join("evil"), b"sha256:aa").unwrap();

        let html = body_text(page_at(&store, "/browse", &session("A"), Some("t")).unwrap()).await;
        assert!(html.contains("/browse/team-a/app"), "{html}");
        assert!(
            !html.contains("script") && !html.contains("&lt;script&gt;"),
            "a name this store could not have written is not a repository: {html}"
        );

        let tags =
            body_text(page_at(&store, "/browse/team-a/app", &session("A"), Some("t")).unwrap())
                .await;
        assert!(tags.contains("v1.0_x-y"), "{tags}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The shape is the whole of the claim the `Kind` column makes, so it is asserted
    /// directly rather than through a page: what a writer here produces is a lowercase
    /// 64-hex half behind a one-word namespace, and everything that merely resembles it is
    /// a tag someone chose.
    #[test]
    fn only_a_lowercase_64_hex_half_behind_a_namespace_is_a_content_key() {
        let hex = "a".repeat(64);
        assert_eq!(
            tag_kind(&format!("snap-{hex}")),
            Some("instruction snapshot")
        );
        assert_eq!(
            tag_kind(&format!("base-{hex}")),
            Some("base image filesystem")
        );
        assert_eq!(
            tag_kind(&format!("blob-{hex}")),
            Some("content-addressed entry")
        );
        for (tag, kind) in [
            (format!("snap-g7-{hex}"), "instruction snapshot"),
            (format!("base-g7-{hex}"), "base image filesystem"),
            (format!("stage-g7-{hex}"), "completed stage"),
            (format!("stage-{hex}"), "completed stage"),
        ] {
            assert_eq!(tag_kind(&tag), Some(kind), "{tag}");
        }
        for tag in [
            format!("snap-g07-{hex}"), // a generation with a leading zero
            format!("snap-g7-{}", "A".repeat(64)),
            format!("snap-{}", "A".repeat(64)), // uppercase: no writer here emits it
            format!("snap-{}", "a".repeat(63)), // too short
            format!("snap-{}", "a".repeat(65)), // too long
            format!("snap-{}", "g".repeat(64)), // not hex
            format!("-{hex}"),                  // no namespace at all
            format!("my-app-{hex}"),            // the namespace is the first word only
            "snap-".to_string(),
            "snap-latest".to_string(),
            "v1.2".to_string(),
            hex.clone(), // a bare hash is not namespaced
        ] {
            assert_eq!(tag_kind(&tag), None, "{tag} was glossed as a content key");
        }
    }

    /// A page of bare hashes explains nothing, so a content key's tag says what kind of
    /// entry it is and the page says once that the repository is virtkit's cache. Asserted
    /// per namespace against the row it belongs to, not against the page as a whole: one
    /// label appearing somewhere would otherwise pass for both.
    #[tokio::test]
    async fn a_cache_tag_says_what_kind_of_entry_it_is() {
        let (dir, store) = store_in("kinds");
        let snap = format!("snap-{}", "1".repeat(64));
        let base = format!("base-{}", "2".repeat(64));
        let stage = format!("stage-g7-{}", "4".repeat(64));
        for tag in [&snap, &base, &stage] {
            store
                .put_manifest("team-a/build-cache", tag, MANIFEST_TYPE, b"{}")
                .unwrap();
        }
        let html = body_text(
            page_at(
                &store,
                "/browse/team-a/build-cache",
                &session("A"),
                Some("t"),
            )
            .unwrap(),
        )
        .await;
        assert!(html.contains("<th>Tag</th><th>Kind</th>"), "{html}");
        for (tag, kind) in [
            (&snap, "instruction snapshot"),
            (&base, "base image filesystem"),
            (&stage, "completed stage"),
        ] {
            assert!(
                html.contains(&format!("{tag}</a></td><td>{kind}</td>")),
                "{tag} is not labelled {kind}: {html}"
            );
        }
        // The caption: what this repository is, and what takes an entry away again. The
        // command in full, so a regression to `vk registry gc` — which sweeps a store on
        // whichever host it is typed on, not this server's — fails here.
        assert!(
            html.contains(
                "virtkit's build cache: each tag is a hash of the build that produced it, \
                 not a version anyone chose. <code>vk-registry gc</code> reclaims the idle \
                 ones."
            ),
            "{html}"
        );

        // A namespace vk does not write still reads as a content key row by row — and so
        // do the ones it does, under a name that is not the cache's. Neither page goes on
        // to call somebody else's repository this cache.
        let other = format!("blob-{}", "3".repeat(64));
        for (repo, tag) in [("team-a/theirs", &other), ("team-a/lookalike", &snap)] {
            store.put_manifest(repo, tag, MANIFEST_TYPE, b"{}").unwrap();
        }
        let theirs =
            body_text(page_at(&store, "/browse/team-a/theirs", &session("A"), Some("t")).unwrap())
                .await;
        assert!(
            theirs.contains(&format!("{other}</a></td><td>content-addressed entry</td>")),
            "{theirs}"
        );
        assert!(!theirs.contains("build cache"), "{theirs}");
        let lookalike = body_text(
            page_at(&store, "/browse/team-a/lookalike", &session("A"), Some("t")).unwrap(),
        )
        .await;
        assert!(
            lookalike.contains(&format!("{snap}</a></td><td>instruction snapshot</td>")),
            "{lookalike}"
        );
        assert!(!lookalike.contains("build cache"), "{lookalike}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tag someone chose gets no gloss, and a repository holding one is not called a
    /// cache — a release named `snap-latest` is the case the hash check exists for, and a
    /// repository with one ordinary tag among its cache entries is somebody's image
    /// repository. The sibling case, a namespace `vk` does not write, belongs to
    /// `a_cache_tag_says_what_kind_of_entry_it_is`.
    #[tokio::test]
    async fn an_ordinary_tag_is_neither_labelled_nor_called_a_cache() {
        let (dir, store) = store_in("plain");
        let snap = format!("snap-{}", "4".repeat(64));
        for tag in ["v1.2", "snap-latest", &snap] {
            store
                .put_manifest("team-a/app", tag, MANIFEST_TYPE, b"{}")
                .unwrap();
        }
        let html =
            body_text(page_at(&store, "/browse/team-a/app", &session("A"), Some("t")).unwrap())
                .await;
        // the cache entry beside them is still labelled
        assert!(
            html.contains(&format!("{snap}</a></td><td>instruction snapshot</td>")),
            "{html}"
        );
        for tag in ["v1.2", "snap-latest"] {
            assert!(
                html.contains(&format!("{tag}</a></td><td></td>")),
                "{tag} was glossed as something: {html}"
            );
        }
        // and the page does not claim to be a cache while it holds them
        assert!(!html.contains("build cache"), "{html}");

        // With no cache entry at all there is no column either, rather than a header over
        // a stripe of blanks — the whole reason the gloss is not simply always rendered.
        for tag in ["v1.2", "snap-latest"] {
            store
                .put_manifest("team-a/plain", tag, MANIFEST_TYPE, b"{}")
                .unwrap();
        }
        let plain =
            body_text(page_at(&store, "/browse/team-a/plain", &session("A"), Some("t")).unwrap())
                .await;
        assert!(!plain.contains("Kind"), "{plain}");
        // No Kind column: the size cell follows the tag link directly, with nothing between.
        assert!(plain.contains("v1.2</a></td><td>2 B</td></tr>"), "{plain}");

        // nor does an empty repository, which has nothing to describe — and it is the
        // rendered listing saying so, not a page that never came back
        let empty =
            body_text(page_at(&store, "/browse/nope", &session("A"), Some("t")).unwrap()).await;
        assert!(empty.contains("no tags"), "{empty}");
        assert!(!empty.contains("Kind"), "{empty}");
        assert!(!empty.contains("build cache"), "{empty}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No table's length is this server's to decide, so each truncates at [`MAX_ROWS`] and
    /// says by how much. Both halves are asserted: how many rows were actually rendered
    /// (the ceiling) and the note (that it says so).
    #[tokio::test]
    async fn every_table_truncates_at_the_row_cap_and_says_so() {
        let (dir, store) = store_in("rows");
        for i in 0..MAX_ROWS + 3 {
            store
                .put_manifest(&format!("repo-{i:04}"), "v1", MANIFEST_TYPE, b"{}")
                .unwrap();
        }
        let html = body_text(page_at(&store, "/browse", &session("A"), Some("t")).unwrap()).await;
        assert_eq!(
            html.matches("<a href=\"/browse/repo-").count(),
            MAX_ROWS,
            "the repo list renders exactly the cap"
        );
        assert!(html.contains("3 more not shown"), "and says it truncated");
        // sorted, so it is the tail of the names that is dropped
        assert!(
            !html.contains("repo-0502"),
            "the last name is the one dropped"
        );

        for i in 0..MAX_ROWS + 4 {
            store
                .put_manifest("many-tags", &format!("v{i:04}"), MANIFEST_TYPE, b"{}")
                .unwrap();
        }
        let html =
            body_text(page_at(&store, "/browse/many-tags", &session("A"), Some("t")).unwrap())
                .await;
        assert_eq!(
            html.matches("/manifests/v").count(),
            MAX_ROWS,
            "the tag list renders exactly the cap"
        );
        assert!(html.contains("4 more not shown"), "and says it truncated");

        let layers: Vec<_> = (0..MAX_ROWS + 2)
            .map(|i| serde_json::json!({"digest": format!("sha256:{i:064x}"), "size": 1}))
            .collect();
        let manifest = serde_json::json!({"layers": layers});
        store
            .put_manifest(
                "big",
                "v1",
                MANIFEST_TYPE,
                &serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        let html = body_text(
            page_at(&store, "/browse/big/manifests/v1", &session("A"), Some("t")).unwrap(),
        )
        .await;
        assert_eq!(
            html.matches("/blobs/sha256:").count(),
            MAX_ROWS,
            "the descriptor table renders exactly the cap"
        );
        assert!(html.contains("2 more not shown"), "and says it truncated");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A parse failure must render differently from a manifest with no blobs.
    /// Pushes reject malformed JSON, so overwrite a valid manifest to simulate
    /// a damaged or older store.
    #[tokio::test]
    async fn an_unparseable_manifest_is_an_error_not_an_empty_one() {
        let (dir, store) = store_in("corrupt");
        let digest = store
            .put_manifest("team-a/app", "v1", MANIFEST_TYPE, b"{}")
            .unwrap();
        std::fs::write(crate::path_of(store.blob_path(&digest[7..])), b"{not json").unwrap();
        let res = page_at(
            &store,
            "/browse/team-a/app/manifests/v1",
            &session("A"),
            Some("t"),
        )
        .unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let html = body_text(res).await;
        assert!(!html.contains("no referenced blobs"), "{html}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With no CSRF token there is nothing a sign-out POST could carry, so the control is
    /// left out rather than rendered as a button whose only outcome is a 403.
    #[tokio::test]
    async fn the_sign_out_control_is_omitted_without_a_token() {
        let (dir, store) = store_in("nocsrf");
        let html = body_text(page_at(&store, "/browse", &session("Alice"), None).unwrap()).await;
        assert!(html.contains("signed in as Alice"), "{html}");
        assert!(!html.contains("<form"), "{html}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A display name is an identity-provider claim: it reaches the page as text, never
    /// as markup. And the sign-out control is a CSRF-carrying POST, not a link.
    #[tokio::test]
    async fn identity_claims_are_escaped_and_sign_out_is_a_guarded_post() {
        let (dir, store) = store_in("nav");
        let html = body_text(
            page_at(
                &store,
                "/browse",
                &session("<script>alert(1)</script>"),
                Some("csrf-token"),
            )
            .unwrap(),
        )
        .await;
        assert!(!html.contains("<script>alert(1)</script>"), "{html}");
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(
            html.contains("<form method=\"post\" action=\"/logout\">"),
            "{html}"
        );
        assert!(
            html.contains("name=\"csrf\" value=\"csrf-token\""),
            "{html}"
        );
        assert!(!html.contains("<a href=\"/logout\""), "{html}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A caption an admin wrote is what the page shows — over the built-in one, and
    /// escaped, since it is plain text written by a person and rendered for everyone who
    /// can read the repository.
    #[tokio::test]
    async fn a_stored_caption_replaces_the_built_in_one() {
        let (dir, store) = store_in("caption");
        let db = Db::open_memory().unwrap();
        let snap = format!("snap-{}", "1".repeat(64));
        store
            .put_manifest("team-a/build-cache", &snap, MANIFEST_TYPE, b"{}")
            .unwrap();

        // nothing stored: the built-in caption, because this repository is one this
        // server can name for itself
        let html = body_text(
            page_at_db(
                &store,
                &db,
                "/browse/team-a/build-cache",
                &session("A"),
                Some("t"),
            )
            .unwrap(),
        )
        .await;
        assert!(
            html.contains("virtkit's build cache: each tag is a hash"),
            "{html}"
        );

        db.set_repo_caption("team-a/build-cache", "task-rs <b>cache</b>")
            .unwrap();
        let html = body_text(
            page_at_db(
                &store,
                &db,
                "/browse/team-a/build-cache",
                &session("A"),
                Some("t"),
            )
            .unwrap(),
        )
        .await;
        assert!(html.contains("task-rs &lt;b&gt;cache&lt;/b&gt;"), "{html}");
        assert!(
            !html.contains("<b>cache</b>"),
            "a caption is text, not markup: {html}"
        );
        assert!(
            !html.contains("virtkit's build cache: each tag is a hash"),
            "the stored caption replaces the built-in one: {html}"
        );

        // cleared: the built-in one is back, so an admin can undo without knowing what it
        // said
        db.set_repo_caption("team-a/build-cache", "   ").unwrap();
        let html = body_text(
            page_at_db(
                &store,
                &db,
                "/browse/team-a/build-cache",
                &session("A"),
                Some("t"),
            )
            .unwrap(),
        )
        .await;
        assert!(
            html.contains("virtkit's build cache: each tag is a hash"),
            "{html}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The edit box is rendered for the session that may save it and for nobody else —
    /// the rule `captions::route` enforces, said on the page before anyone types.
    #[tokio::test]
    async fn only_an_admin_session_is_offered_the_caption_box() {
        let (dir, store) = store_in("caption-form");
        let db = Db::open_memory().unwrap();
        store
            .put_manifest("team-a/app", "v1", MANIFEST_TYPE, b"{}")
            .unwrap();
        let page = async |principal, csrf| {
            body_text(page_at_db(&store, &db, "/browse/team-a/app", principal, csrf).unwrap()).await
        };

        let (admin_p, plain_p) = (admin_session("A"), session("B"));
        let admin = page(&admin_p, Some("tok")).await;
        assert!(admin.contains("action=\"/settings/captions\""), "{admin}");
        assert!(
            admin.contains("name=\"repo\" value=\"team-a/app\""),
            "{admin}"
        );

        let plain = page(&plain_p, Some("tok")).await;
        assert!(!plain.contains("/settings/captions"), "{plain}");
        // and an admin whose session carries no CSRF token is not shown a form that would
        // only be refused, the rule the sign-out control already follows
        let unarmed = page(&admin_p, None).await;
        assert!(!unarmed.contains("/settings/captions"), "{unarmed}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A repository's page reports on-disk bytes: a per-tag `Size` column and a deduped
    /// repository total. The figure is the real stored size of the manifest blob plus the
    /// config/layer blobs it references.
    #[tokio::test]
    async fn on_disk_sizes_render_on_the_tag_page() {
        let (dir, store) = store_in("sizes");
        let cfg = store.put_blob(b"a small config blob").unwrap();
        let manifest = serde_json::json!({
            "mediaType": MANIFEST_TYPE,
            "config": {"digest": cfg, "size": 19,
                       "mediaType": "application/vnd.oci.image.config.v1+json"},
            "layers": []
        });
        let mbytes = serde_json::to_vec(&manifest).unwrap();
        store
            .put_manifest("team-a/app", "v1", MANIFEST_TYPE, &mbytes)
            .unwrap();
        // Both blobs are stored uncompressed (tiny), so the on-disk total is exactly the
        // manifest bytes plus the 19-byte config, deduped to one tag.
        let expected = mbytes.len() as u64 + 19;

        let tags =
            body_text(page_at(&store, "/browse/team-a/app", &session("A"), Some("t")).unwrap())
                .await;
        assert!(tags.contains("<th>Size</th>"), "{tags}");
        assert!(tags.contains(&format!("<td>{expected} B</td>")), "{tags}");
        assert!(
            tags.contains(&format!("{expected} B on disk across 1 tag.")),
            "{tags}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A tag whose manifest cannot be read is an em dash in the size column, not `0 B` — a
    /// pushed manifest body that is not valid JSON references no blobs, so its own bytes are
    /// still counted, but a tag pointing at a digest with no blob at all resolves to nothing.
    #[tokio::test]
    async fn an_unresolvable_tag_sizes_as_a_dash() {
        let (dir, store) = store_in("dash");
        // a tag pointing at a manifest digest this store does not hold
        let planted = dir.join("repos/team-a/app/tags");
        std::fs::create_dir_all(&planted).unwrap();
        std::fs::write(planted.join("v1"), format!("sha256:{}", "a".repeat(64))).unwrap();
        let tags =
            body_text(page_at(&store, "/browse/team-a/app", &session("A"), Some("t")).unwrap())
                .await;
        assert!(tags.contains("v1</a></td><td>&mdash;</td>"), "{tags}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The delete control is a CSRF-carrying POST to `tags::route`, rendered for the admin
    /// session that may make it and for nobody else — the same gate the caption box follows.
    #[tokio::test]
    async fn the_delete_control_is_offered_only_to_an_admin_session() {
        let (dir, store) = store_in("delete-form");
        let db = Db::open_memory().unwrap();
        store
            .put_manifest("team-a/app", "v1", MANIFEST_TYPE, b"{}")
            .unwrap();
        let page = async |principal, csrf| {
            body_text(page_at_db(&store, &db, "/browse/team-a/app", principal, csrf).unwrap()).await
        };
        let (admin_p, plain_p) = (admin_session("A"), session("B"));

        let admin = page(&admin_p, Some("tok")).await;
        assert!(
            admin.contains("<a href=\"/browse\" aria-current=\"page\">"),
            "a repository's page sits under Browse: {admin}"
        );
        assert!(
            admin.contains("action=\"/settings/tags/delete\""),
            "{admin}"
        );
        assert!(admin.contains("name=\"tag\" value=\"v1\""), "{admin}");
        assert!(
            admin.contains("name=\"repo\" value=\"team-a/app\""),
            "{admin}"
        );
        assert!(
            admin.contains("<button type=\"submit\" class=\"danger\">Delete</button>"),
            "{admin}"
        );

        // a non-admin session and an admin without a CSRF token are shown no such control
        let plain = page(&plain_p, Some("tok")).await;
        assert!(!plain.contains("/settings/tags/delete"), "{plain}");
        let unarmed = page(&admin_p, None).await;
        assert!(!unarmed.contains("/settings/tags/delete"), "{unarmed}");

        // Nobody can delete a tag that records a share.
        let held = "held/ci-pipeline/gl/42/7";
        let tags = dir.join("repos").join(held).join("tags");
        std::fs::create_dir_all(&tags).unwrap();
        std::fs::write(tags.join("received"), format!("sha256:{}", "a".repeat(64))).unwrap();
        let page = page_at_db(
            &store,
            &db,
            &format!("/browse/{held}"),
            &admin_p,
            Some("tok"),
        );
        let shown = body_text(page.unwrap()).await;
        assert!(shown.contains("received</a>"), "{shown}");
        assert!(!shown.contains("/settings/tags/delete"), "{shown}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `delete_tag` unlinks the tag pointer, leaves the content-addressed blobs for the gc,
    /// is idempotent, and refuses anything that is not a `(repository, tag)` pair.
    #[test]
    fn delete_tag_drops_the_pointer_and_is_idempotent() {
        let (dir, store) = store_in("delete");
        store
            .put_manifest("team-a/app", "v1", MANIFEST_TYPE, b"{}")
            .unwrap();
        assert!(store.get_manifest("team-a/app", "v1").unwrap().is_some());
        assert!(store.delete_tag("team-a/app", "v1").unwrap());
        assert!(store.get_manifest("team-a/app", "v1").unwrap().is_none());
        // already gone is success, not an error
        assert!(!store.delete_tag("team-a/app", "v1").unwrap());
        // a digest is not a tag, and a name component may not traverse
        assert!(store.delete_tag("team-a/app", "sha256:aa").is_err());
        assert!(store.delete_tag("../escape", "v1").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
