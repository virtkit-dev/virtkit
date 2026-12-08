//! Shared column names, base defaults and `--columns` selection for `vk list` and `vk dev list`.

use anyhow::{Result, bail};

/// A column of `vk list` or `vk dev list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Col {
    Name,
    Status,
    Pid,
    Mem,
    OnDisk,
    CreatedBy,
    Workspace,
    LastBoot,
    Kind,
    Env,
    Image,
    Ip,
    Published,
    Flags,
    ExecAddress,
    Stale,
}

impl Col {
    const EVERY: [Col; 16] = [
        Col::Name,
        Col::Status,
        Col::Pid,
        Col::Mem,
        Col::OnDisk,
        Col::CreatedBy,
        Col::Workspace,
        Col::LastBoot,
        Col::Kind,
        Col::Env,
        Col::Image,
        Col::Ip,
        Col::Published,
        Col::Flags,
        Col::ExecAddress,
        Col::Stale,
    ];

    /// The column's title: one word, `_` joining its parts.
    pub fn title(self) -> &'static str {
        match self {
            Col::Name => "NAME",
            Col::Status => "STATUS",
            Col::Pid => "PID",
            Col::Mem => "MEM",
            Col::OnDisk => "ON_DISK",
            Col::CreatedBy => "CREATED_BY",
            Col::Workspace => "WORKSPACE",
            Col::LastBoot => "LAST_BOOT",
            Col::Kind => "KIND",
            Col::Env => "ENV",
            Col::Image => "IMAGE",
            Col::Ip => "IP",
            Col::Published => "PUBLISHED",
            Col::Flags => "FLAGS",
            Col::ExecAddress => "EXEC_ADDRESS",
            Col::Stale => "STALE",
        }
    }

    /// A column by its title, in any case, `-` standing for `_` (`on-disk`, `CREATED_BY`).
    fn parse(word: &str) -> Option<Col> {
        let word = word.to_ascii_uppercase().replace('-', "_");
        Col::EVERY.into_iter().find(|c| c.title() == word)
    }
}

/// Default columns shared by both listings.
pub const DEFAULTS: &[Col] = &[
    Col::Name,
    Col::Status,
    Col::Pid,
    Col::Mem,
    Col::OnDisk,
    Col::CreatedBy,
];

/// Select columns from a comma-separated list. Plain names set the base columns in order.
/// With no plain names, including no spec, use the defaults. Append `+NAME` columns after
/// the base. `all` expands to the columns in `offer`, in order. Append columns requested by
/// other flags (`--published`, `--wide` for EXEC_ADDRESS, and `--stale`). Each appears once.
pub fn choose(
    offer: &[Col],
    defaults: &[Col],
    spec: Option<&str>,
    added: &[Col],
) -> Result<Vec<Col>> {
    let mut base: Vec<Col> = Vec::new();
    let mut plus: Vec<Col> = Vec::new();
    let mut plain = false;
    for word in spec.unwrap_or_default().split(',').map(str::trim) {
        if word.is_empty() {
            continue;
        }
        let (into, word) = match word.strip_prefix('+') {
            Some(w) => (&mut plus, w.trim()),
            None => {
                plain = true;
                (&mut base, word)
            }
        };
        if word.eq_ignore_ascii_case("all") {
            into.extend_from_slice(offer);
            continue;
        }
        let Some(col) = Col::parse(word) else {
            bail!("no column {word:?}: the columns are {}", titles(offer));
        };
        if !offer.contains(&col) {
            bail!(
                "this listing has no {} column: its columns are {}",
                col.title(),
                titles(offer)
            );
        }
        into.push(col);
    }
    if !plain {
        base = defaults.to_vec();
    }
    let mut out: Vec<Col> = Vec::new();
    for col in base.into_iter().chain(plus).chain(added.iter().copied()) {
        if offer.contains(&col) && !out.contains(&col) {
            out.push(col);
        }
    }
    Ok(out)
}

/// A plain column name or `all` suppresses automatic columns such as FLAGS.
pub fn explicit(spec: Option<&str>) -> bool {
    spec.is_some_and(|s| {
        s.split(',')
            .map(str::trim)
            .any(|w| !w.is_empty() && !w.starts_with('+'))
    })
}

fn titles(cols: &[Col]) -> String {
    cols.iter()
        .map(|c| c.title().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFER: &[Col] = &[
        Col::Name,
        Col::Status,
        Col::Pid,
        Col::Mem,
        Col::OnDisk,
        Col::CreatedBy,
        Col::LastBoot,
        Col::Published,
    ];

    #[test]
    fn a_spec_sets_adds_to_or_expands_the_columns() {
        let c = |spec: Option<&str>, added: &[Col]| choose(OFFER, DEFAULTS, spec, added);
        assert_eq!(c(None, &[]).unwrap(), DEFAULTS);
        assert_eq!(
            c(Some("mem,NAME,on-disk"), &[]).unwrap(),
            [Col::Mem, Col::Name, Col::OnDisk]
        );
        let mut plus = DEFAULTS.to_vec();
        plus.push(Col::LastBoot);
        assert_eq!(c(Some("+last_boot"), &[]).unwrap(), plus);
        assert_eq!(c(Some("all"), &[]).unwrap(), OFFER);
        // A flag's column joins whatever is chosen, once.
        assert_eq!(
            c(Some("name,published"), &[Col::Published]).unwrap(),
            [Col::Name, Col::Published]
        );
        let err = c(Some("name,size"), &[]).unwrap_err().to_string();
        assert!(
            err.contains("no column \"size\"") && err.contains("on_disk"),
            "{err}"
        );
        let err = c(Some("flags"), &[]).unwrap_err().to_string();
        assert!(err.contains("no FLAGS column"), "{err}");
        assert!(explicit(Some("name,+pid")) && !explicit(Some("+pid")) && !explicit(None));
    }
}
