//! Conditional requests and byte ranges on the distribution listener: one evaluation for
//! files and for the representations built in memory (listings, directory and entry info).
//!
//! A date validates nothing under a name whose bytes can change: an entry's mtime has
//! one-second resolution, copies keep theirs, and a link can move to an older file. Dates are
//! honoured only under a URL whose bytes never change (a snapshot or a capability); by name
//! the strong `ETag` is the only validator.

use hyper::HeaderMap;
use hyper::header::{
    IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, RANGE,
};

/// What a representation can be validated against.
#[derive(Clone, Debug)]
pub struct Validators {
    /// Quoted, strong.
    pub etag: String,
    /// Seconds since the epoch, sent as `Last-Modified`.
    pub mtime: Option<u64>,
    pub len: u64,
    /// Whether the URL's bytes never change, so dates may validate.
    pub immutable: bool,
}

/// What a request gets of a representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Full,
    Partial { start: u64, len: u64 },
    NotModified,
    PreconditionFailed,
    Unsatisfiable,
}

/// The conditions and range a request carries, read once.
#[derive(Clone, Debug, Default)]
pub struct Conditions {
    if_match: Option<String>,
    if_none_match: Option<String>,
    if_modified_since: Option<String>,
    if_unmodified_since: Option<String>,
    if_range: Option<String>,
    range: Option<String>,
    /// More than one `Range` header: served whole.
    ranges: bool,
}

impl Conditions {
    pub fn of(headers: &HeaderMap) -> Conditions {
        // Several fields of one list header are one list.
        let joined = |name| {
            let values: Vec<&str> = headers
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            (!values.is_empty()).then(|| values.join(","))
        };
        let one = |name| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        Conditions {
            if_match: joined(IF_MATCH),
            if_none_match: joined(IF_NONE_MATCH),
            if_modified_since: one(IF_MODIFIED_SINCE),
            if_unmodified_since: one(IF_UNMODIFIED_SINCE),
            if_range: one(IF_RANGE),
            range: one(RANGE),
            ranges: headers.get_all(RANGE).iter().count() > 1,
        }
    }
}

fn date(s: &str) -> Option<u64> {
    httpdate::parse_http_date(s.trim())
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// The tags of an `If-Match`/`If-None-Match` list, `W/` kept; `None` for `*`.
fn tags(list: &str) -> Option<Vec<&str>> {
    if list.trim() == "*" {
        return None;
    }
    Some(
        list.split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect(),
    )
}

/// Apply RFC 9110 precedence. Check `If-Match` or, in its absence, `If-Unmodified-Since`,
/// then `If-None-Match` or `If-Modified-Since`. For GET only, check `If-Range` before
/// applying the range.
pub fn evaluate(head: bool, c: &Conditions, v: &Validators) -> Outcome {
    let dated = |d: &Option<String>| d.as_deref().filter(|_| v.immutable).and_then(date);
    match &c.if_match {
        Some(list) => {
            if let Some(tags) = tags(list)
                && !tags.contains(&v.etag.as_str())
            {
                return Outcome::PreconditionFailed;
            }
        }
        None => {
            if let (Some(d), Some(m)) = (dated(&c.if_unmodified_since), v.mtime)
                && m > d
            {
                return Outcome::PreconditionFailed;
            }
        }
    }
    match &c.if_none_match {
        Some(list) => {
            let weak = |t: &str| t.strip_prefix("W/").unwrap_or(t).to_string();
            let hit = match tags(list) {
                None => true,
                Some(tags) => tags.iter().any(|t| weak(t) == weak(&v.etag)),
            };
            if hit {
                return Outcome::NotModified;
            }
        }
        None => {
            if let (Some(d), Some(m)) = (dated(&c.if_modified_since), v.mtime)
                && m <= d
            {
                return Outcome::NotModified;
            }
        }
    }
    if head || c.ranges {
        return Outcome::Full;
    }
    let Some(range) = &c.range else {
        return Outcome::Full;
    };
    if let Some(validator) = &c.if_range {
        let validator = validator.trim();
        let applies = if validator.starts_with('"') {
            validator == v.etag
        } else if validator.starts_with("W/") {
            false
        } else {
            v.immutable
                && v.mtime.is_some()
                && validator == crate::objects::http_date_secs(v.mtime.unwrap_or(0))
        };
        if !applies {
            return Outcome::Full;
        }
    }
    range_of(range, v.len)
}

/// One byte range of `len` bytes: `bytes=a-b`, `bytes=a-` or `bytes=-n`. Another unit,
/// several ranges or anything malformed is served whole, as RFC 9110 allows.
pub fn range_of(range: &str, len: u64) -> Outcome {
    let Some(spec) = range.trim().strip_prefix("bytes=") else {
        return Outcome::Full;
    };
    // No whitespace inside a range (RFC 9110 §14.1.2): `bytes=0 - 1` is malformed.
    let Some((first, last)) = spec.split_once('-') else {
        return Outcome::Full;
    };
    let num = |s: &str| {
        (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    if first.is_empty() {
        let Some(n) = num(last) else {
            return Outcome::Full;
        };
        if n == 0 {
            return Outcome::Unsatisfiable;
        }
        if len == 0 {
            return Outcome::Full;
        }
        let n = n.min(len);
        return Outcome::Partial {
            start: len - n,
            len: n,
        };
    }
    let Some(start) = num(first) else {
        return Outcome::Full;
    };
    let end = match last {
        "" => u64::MAX,
        l => match num(l) {
            Some(e) => e,
            None => return Outcome::Full,
        },
    };
    if start > end {
        return Outcome::Full;
    }
    if start >= len {
        return Outcome::Unsatisfiable;
    }
    let end = end.min(len - 1);
    Outcome::Partial {
        start,
        len: end - start + 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(len: u64, immutable: bool) -> Validators {
        Validators {
            etag: "\"abc\"".into(),
            mtime: Some(1_000_000_000),
            len,
            immutable,
        }
    }

    fn with(pairs: &[(&str, &str)]) -> Conditions {
        let mut h = HeaderMap::new();
        for (k, val) in pairs {
            h.append(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                val.parse().unwrap(),
            );
        }
        Conditions::of(&h)
    }

    #[test]
    fn a_range_is_one_span_or_ignored() {
        use Outcome::*;
        let p = |start, len| Partial { start, len };
        for (range, len, want) in [
            ("bytes=0-0", 10, p(0, 1)),
            ("bytes=0-", 10, p(0, 10)),
            ("bytes=-1", 10, p(9, 1)),
            ("bytes=-0", 10, Unsatisfiable),
            ("bytes=5-2", 10, Full),
            ("bytes=a-b", 10, Full),
            ("bytes=0 - 1", 10, Full),
            ("bytes= 0-1", 10, Full),
            ("bytes=0-1,3-4", 10, Full),
            ("items=0-1", 10, Full),
            ("bytes=10-", 10, Unsatisfiable),
            ("bytes=9-", 10, p(9, 1)),
            ("bytes=5-100", 10, p(5, 5)),
            ("bytes=-100", 10, p(0, 10)),
            ("bytes=0-999999999999999999999999999999", 10, Full),
            ("bytes=0-0", 0, Unsatisfiable),
            ("bytes=0-", 0, Unsatisfiable),
            ("bytes=-1", 0, Full),
            ("bytes=-0", 0, Unsatisfiable),
            ("bytes=5-2", 0, Full),
            ("items=0-1", 0, Full),
        ] {
            assert_eq!(range_of(range, len), want, "{range} of {len}");
        }
        // several Range fields are served whole
        let c = with(&[("range", "bytes=0-0"), ("range", "bytes=1-1")]);
        assert_eq!(evaluate(false, &c, &v(10, false)), Full);
        // and HEAD ignores a range
        assert_eq!(
            evaluate(true, &with(&[("range", "bytes=0-0")]), &v(10, false)),
            Full
        );
    }

    #[test]
    fn conditions_follow_their_precedence() {
        use Outcome::*;
        let val = v(10, true);
        // If-Match missing the tag fails, whatever If-None-Match says
        let c = with(&[("if-match", "\"other\""), ("if-none-match", "\"abc\"")]);
        assert_eq!(evaluate(false, &c, &val), PreconditionFailed);
        assert_eq!(evaluate(false, &with(&[("if-match", "*")]), &val), Full);
        assert_eq!(
            evaluate(false, &with(&[("if-match", "\"x\", \"abc\"")]), &val),
            Full
        );
        // a weak tag never matches If-Match
        assert_eq!(
            evaluate(false, &with(&[("if-match", "W/\"abc\"")]), &val),
            PreconditionFailed
        );
        // If-None-Match compares weakly, and its presence disables If-Modified-Since
        assert_eq!(
            evaluate(false, &with(&[("if-none-match", "W/\"abc\"")]), &val),
            NotModified
        );
        assert_eq!(
            evaluate(true, &with(&[("if-none-match", "*")]), &val),
            NotModified
        );
        let c = with(&[
            ("if-none-match", "\"other\""),
            ("if-modified-since", "Sun, 09 Sep 2001 01:46:40 GMT"),
        ]);
        assert_eq!(evaluate(false, &c, &val), Full);
        // If-Match present disables If-Unmodified-Since
        let c = with(&[
            ("if-match", "\"abc\""),
            ("if-unmodified-since", "Sun, 09 Sep 2001 01:46:39 GMT"),
        ]);
        assert_eq!(evaluate(false, &c, &val), Full);
    }

    #[test]
    fn a_date_validates_only_an_immutable_url() {
        use Outcome::*;
        let at = "Sun, 09 Sep 2001 01:46:40 GMT";
        let before = "Sun, 09 Sep 2001 01:46:39 GMT";
        for (immutable, ims, ius, ir) in [
            (
                true,
                NotModified,
                PreconditionFailed,
                Partial { start: 0, len: 1 },
            ),
            (false, Full, Full, Full),
        ] {
            let val = v(10, immutable);
            assert_eq!(
                evaluate(false, &with(&[("if-modified-since", at)]), &val),
                ims
            );
            assert_eq!(
                evaluate(false, &with(&[("if-unmodified-since", before)]), &val),
                ius
            );
            let c = with(&[("range", "bytes=0-0"), ("if-range", at)]);
            assert_eq!(evaluate(false, &c, &val), ir);
        }
        // a date that is not Last-Modified exactly sends the whole
        let c = with(&[("range", "bytes=0-0"), ("if-range", before)]);
        assert_eq!(evaluate(false, &c, &v(10, true)), Full);
        // If-Modified-Since predates the file, so send the full response
        assert_eq!(
            evaluate(false, &with(&[("if-modified-since", before)]), &v(10, true)),
            Full
        );
    }

    #[test]
    fn if_range_takes_the_strong_etag() {
        use Outcome::*;
        let val = v(10, false);
        let c = with(&[("range", "bytes=0-0"), ("if-range", "\"abc\"")]);
        assert_eq!(evaluate(false, &c, &val), Partial { start: 0, len: 1 });
        let c = with(&[("range", "bytes=0-0"), ("if-range", "W/\"abc\"")]);
        assert_eq!(evaluate(false, &c, &val), Full);
        let c = with(&[("range", "bytes=0-0"), ("if-range", "\"old\"")]);
        assert_eq!(evaluate(false, &c, &val), Full);
    }
}
