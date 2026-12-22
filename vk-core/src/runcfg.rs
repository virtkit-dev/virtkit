//! The runtime configuration of an image: what a container runtime would take from
//! the OCI image config (`Env`/`User`/`WorkingDir`/`Entrypoint`/`Cmd`).
//!
//! The builder exports it as a JSON sidecar next to a built ext4 (the image itself
//! stays byte-clean — config is supplied at boot, compose-style, never baked in), and
//! the host hands the merged result (image defaults + per-service overrides) to the
//! guest agent through the boot initramfs.

use serde::{Deserialize, Serialize};

/// Name of the boot-time config entry in the agent initramfs — the agent (as
/// initramfs `/init`) reads it at `/virtkit-service.json` *before* pivoting into the
/// real root (the pivot hides the initramfs).
pub const INITRAMFS_PATH: &str = "virtkit-service.json";

/// Archive path listing modules for the guest initrd's `modprobe` to load before mounting root.
pub const MODPROBE_LIST: &str = "virtkit-modprobe";

/// Per-launch archive member containing `boot=/dev/vdaN` and, when the agent mounts
/// the root partition, `root=/dev/vdaN`.
pub const DISK_LAYOUT: &str = "virtkit-disk";

/// Guest file the embedded SSH server reads into every session's environment: how a
/// development environment's `exec-env` reaches Remote-SSH's server process and terminals.
/// The host writes it (as root, mode 0600) once the guest is up and again on every attach,
/// so a changed value needs no restart — the next session sees it. Sessions the exec channel
/// opens get their environment per call and never read it.
///
/// The format is one `KEY=VALUE` per line, `KEY` matching `[A-Za-z_][A-Za-z0-9_]*` and
/// `VALUE` running to the end of the line (a CRLF ending is stripped; `=` in the value is
/// not special). A line whose first non-blank character is `#` is a comment, and a blank
/// line is nothing. `HOME` is the login user's and is not taken from here — the session's
/// working directory comes from the same passwd entry and would not follow it. The agent
/// skips anything else with a log line, and reads the file at all only once the descriptor
/// says it is a root-owned 0600 regular file, so nothing in the guest can plant one.
pub const SESSION_ENV_PATH: &str = "/run/virtkit-session-env";

/// Who becomes PID 1 once the preinit hands the guest over, named on the guest kernel
/// cmdline in `VIRTKIT_INIT`. The driver writes the token and the guest agent reads it
/// back, both through this enum, so neither side spells a token of its own — a boot whose
/// axis one of them silently did not recognize is then not expressible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageInit {
    /// The image's own init: the [`RunConfig`]'s `handoff.init` argv when it has one, else
    /// `VIRTKIT_HANDOFF` when the host named one, else `/sbin/init`.
    Init,
    /// The image's ENTRYPOINT+CMD, from its [`RunConfig`], exec'd as PID 1.
    Entrypoint,
}

impl ImageInit {
    /// Every axis, so a cmdline token can be resolved back to one. Keep it complete:
    /// [`ImageInit::from_token`] resolves only what is listed here.
    pub const ALL: [ImageInit; 2] = [ImageInit::Init, ImageInit::Entrypoint];

    /// This axis's `VIRTKIT_INIT` token, which is also its `--init` / `x-virtkit.init` value.
    pub fn token(self) -> &'static str {
        match self {
            ImageInit::Init => "image",
            ImageInit::Entrypoint => "entrypoint",
        }
    }

    /// The axis a `VIRTKIT_INIT` token names, or `None` when nothing does.
    pub fn from_token(token: &str) -> Option<ImageInit> {
        ImageInit::ALL.into_iter().find(|i| i.token() == token)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunConfig {
    /// Environment, in declaration order (later keys override earlier ones).
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// User to run as (name or uid[:gid]); empty = root.
    #[serde(default)]
    pub user: String,
    /// Working directory; empty = `/`.
    #[serde(default)]
    pub workdir: String,
    /// Entrypoint argv (a shell-form ENTRYPOINT is already wrapped as
    /// `["/bin/sh", "-c", …]`).
    #[serde(default)]
    pub entrypoint: Vec<String>,
    /// Default arguments appended to the entrypoint (or the full argv when the
    /// entrypoint is empty).
    #[serde(default)]
    pub cmd: Vec<String>,
    /// TCP ports the image declares via `EXPOSE` (the OCI config's `ExposedPorts`),
    /// deduplicated. A CI `services:` guest gates its readiness on these: it does not
    /// advertise itself as up until each is accepting connections, so the job never
    /// races a still-initializing database. UDP ports are dropped (not probeable this
    /// way); empty = no port gate (readiness is just "the guest booted").
    #[serde(default)]
    pub exposed_ports: Vec<u16>,
    /// How [`ImageInit::Init`] hands PID 1 to the image. A boot-time setting, never part of an
    /// image's own config, so the build's sidecar leaves it out.
    #[serde(default, skip_serializing_if = "Handoff::is_empty")]
    pub handoff: Handoff,
    /// Boot-time selection of `env` variables to restore at login. `None` defaults to all
    /// with vk-agent as PID 1 and none with the image's own init ([`ImageInit`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_env: Option<LoginEnv>,
}

/// Variables the login profile hook restores from the run environment.
/// Compose `x-virtkit.login_env` accepts `"all"` or a list of names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LoginEnvRepr", into = "LoginEnvRepr")]
pub enum LoginEnv {
    All,
    /// Restore only these names. An empty list disables the hook.
    Names(Vec<String>),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum LoginEnvRepr {
    Word(String),
    Names(Vec<String>),
}

impl TryFrom<LoginEnvRepr> for LoginEnv {
    type Error = String;

    fn try_from(repr: LoginEnvRepr) -> Result<LoginEnv, String> {
        match repr {
            LoginEnvRepr::Word(word) if word == LoginEnv::ALL => Ok(LoginEnv::All),
            LoginEnvRepr::Word(word) => Err(format!(
                "expected {:?} or a list of variable names, got {word:?}",
                LoginEnv::ALL
            )),
            LoginEnvRepr::Names(names) => LoginEnv::names(names),
        }
    }
}

impl From<LoginEnv> for LoginEnvRepr {
    fn from(login_env: LoginEnv) -> LoginEnvRepr {
        match login_env {
            LoginEnv::All => LoginEnvRepr::Word(LoginEnv::ALL.into()),
            LoginEnv::Names(names) => LoginEnvRepr::Names(names),
        }
    }
}

impl LoginEnv {
    const ALL: &str = "all";

    /// Validate that each name is a shell variable name.
    pub fn names(names: Vec<String>) -> Result<LoginEnv, String> {
        match names.iter().find(|name| !is_env_name(name)) {
            Some(bad) => Err(format!("{bad:?} is not a variable name")),
            None => Ok(LoginEnv::Names(names)),
        }
    }

    /// Parse comma-separated names. An empty string selects nothing.
    pub fn from_list(list: &str) -> Result<LoginEnv, String> {
        if list.is_empty() {
            return Ok(LoginEnv::Names(Vec::new()));
        }
        LoginEnv::names(list.split(',').map(str::to_string).collect())
    }

    /// Parse `all` or a comma-separated list ([`LoginEnv::from_list`]).
    pub fn from_flag(value: &str) -> Result<LoginEnv, String> {
        if value == LoginEnv::ALL {
            return Ok(LoginEnv::All);
        }
        LoginEnv::from_list(value)
    }

    pub fn selects(&self, name: &str) -> bool {
        match self {
            LoginEnv::All => true,
            LoginEnv::Names(names) => names.iter().any(|n| n == name),
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, LoginEnv::Names(names) if names.is_empty())
    }
}

/// Whether a POSIX shell can assign `name`: `[A-Za-z_][A-Za-z0-9_]*`.
pub fn is_env_name(name: &str) -> bool {
    let mut b = name.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// What [`ImageInit::Init`] runs when the agent hands PID 1 over (compose `x-virtkit`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Handoff {
    /// The init and its arguments; empty = `VIRTKIT_HANDOFF`, else `/sbin/init`, with none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub init: Vec<String>,
    /// A command the agent runs to completion, as root on the still-writable root and with the
    /// exec channel up, before it hands PID 1 over; empty = none. The init runs only if this
    /// exits 0.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prepare: Vec<String>,
}

impl Handoff {
    pub fn is_empty(&self) -> bool {
        self.init.is_empty() && self.prepare.is_empty()
    }
}

impl RunConfig {
    /// The effective argv a service runs: entrypoint then cmd (Docker semantics).
    pub fn argv(&self) -> Vec<String> {
        self.entrypoint.iter().chain(&self.cmd).cloned().collect()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("RunConfig always serializes")
    }

    pub fn from_json(json: &str) -> Result<RunConfig, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// The config an image's sidecar holds. `login_env` belongs to a boot: here it is ignored,
    /// whatever its value, so that a bad one does not lose the image's user.
    pub fn from_image(json: &[u8]) -> Result<RunConfig, serde_json::Error> {
        RunConfig::from_image_fields(serde_json::from_slice(json)?)
    }

    fn from_image_fields(
        mut fields: serde_json::Map<String, serde_json::Value>,
    ) -> Result<RunConfig, serde_json::Error> {
        fields.remove("login_env");
        serde_json::from_value(fields.into())
    }

    /// [`RunConfig::from_image`] as a field's `deserialize_with`.
    pub fn image_field<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<RunConfig>, D::Error> {
        Option::deserialize(deserializer)?
            .map(RunConfig::from_image_fields)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_init_round_trips_through_its_cmdline_token() {
        for axis in ImageInit::ALL {
            assert_eq!(ImageInit::from_token(axis.token()), Some(axis));
        }
        assert_eq!(ImageInit::from_token("default"), None);
        assert_eq!(ImageInit::from_token(""), None);
    }

    #[test]
    fn argv_chains_entrypoint_and_cmd() {
        let c = RunConfig {
            entrypoint: vec!["redis-server".into()],
            cmd: vec!["--appendonly".into(), "yes".into()],
            ..Default::default()
        };
        assert_eq!(c.argv(), ["redis-server", "--appendonly", "yes"]);
    }

    #[test]
    fn json_roundtrip_and_missing_fields_default() {
        let c = RunConfig {
            env: vec![("PATH".into(), "/bin".into())],
            user: "app".into(),
            ..Default::default()
        };
        let j = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<RunConfig>(&j).unwrap(), c);
        // forward compat: absent fields default rather than erroring.
        let c: RunConfig = serde_json::from_str(r#"{"user":"app"}"#).unwrap();
        assert_eq!(c.user, "app");
        assert!(c.env.is_empty() && c.argv().is_empty());
        assert_eq!(c.login_env, None);
        // Older agents ignore unknown settings.
        assert!(RunConfig::from_json(r#"{"not_yet_known":["x"]}"#).is_ok());
    }

    #[test]
    fn an_images_config_has_no_login_env() {
        for login_env in ["\"all\"", "[\"A\"]", "\"none\"", "7"] {
            let json = format!(r#"{{"user":"app","login_env":{login_env}}}"#);
            let config = RunConfig::from_image(json.as_bytes()).unwrap();
            assert_eq!((config.user.as_str(), config.login_env), ("app", None));
        }
        assert!(RunConfig::from_image(b"{").is_err());
        assert!(RunConfig::from_image(b"[]").is_err());
    }

    #[test]
    fn login_env_is_all_or_a_list_of_names() {
        assert!(!RunConfig::default().to_json().contains("login_env"));
        let names = |n: &[&str]| LoginEnv::Names(n.iter().map(|n| n.to_string()).collect());
        for (json, want) in [
            (r#""all""#, LoginEnv::All),
            ("[]", names(&[])),
            (r#"["A","_b1"]"#, names(&["A", "_b1"])),
            // A list names variables, whatever they are called.
            (r#"["all"]"#, names(&["all"])),
        ] {
            assert_eq!(serde_json::from_str::<LoginEnv>(json).unwrap(), want);
            assert_eq!(serde_json::to_string(&want).unwrap(), json);
            let c = RunConfig {
                login_env: Some(want),
                ..Default::default()
            };
            assert_eq!(RunConfig::from_json(&c.to_json()).unwrap(), c);
        }
        for bad in [
            r#""none""#,
            r#""""#,
            "true",
            r#"["A B"]"#,
            r#"[""]"#,
            "[1]",
            "{}",
        ] {
            assert!(serde_json::from_str::<LoginEnv>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_login_env_list_selects_its_names_alone() {
        assert_eq!(LoginEnv::from_flag("all").unwrap(), LoginEnv::All);
        assert_eq!(
            LoginEnv::from_list("all").unwrap(),
            LoginEnv::Names(vec!["all".into()])
        );
        let none = LoginEnv::from_flag("").unwrap();
        assert!(none.is_empty() && !none.selects("A"));
        let some = LoginEnv::from_flag("A,B,A").unwrap();
        assert!(some.selects("A") && some.selects("B"));
        assert!(!some.is_empty() && !some.selects("a") && !some.selects("PATH"));
        assert!(LoginEnv::All.selects("PATH") && !LoginEnv::All.is_empty());
        for bad in ["A,", ",A", "A,,B", "A, B", "1A", "A=1", "PATH;id"] {
            let err = LoginEnv::from_flag(bad).unwrap_err();
            assert!(err.contains("is not a variable name"), "{bad}: {err}");
        }
    }

    #[test]
    fn env_names_are_what_a_shell_can_assign() {
        for good in ["A", "_", "a_1", "PATH"] {
            assert!(is_env_name(good), "{good}");
        }
        for bad in ["", "1A", "A-B", "A.B", "é", "A B"] {
            assert!(!is_env_name(bad), "{bad}");
        }
    }
}
