use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug, Deserialize)]
pub struct Config {
    /// Used by `run` (stdio). Optional so a config that only describes HTTP
    /// servers doesn't have to carry an empty `[target]` section purely to
    /// satisfy the parser — a section that exists only to be ignored is
    /// noise that reads like a requirement.
    #[serde(default)]
    pub target: TargetConfig,
    /// Used by `serve` (HTTP). One entry per upstream, each getting its own
    /// loopback port. Optional so existing stdio-only configs keep parsing
    /// exactly as they did.
    #[serde(default)]
    pub server: Vec<ServerConfig>,
    pub logging: LoggingConfig,
    /// Phase 3.5 chain-hardening sections. All optional and all default
    /// on, so a config written before Phase 3.5 existed parses unchanged
    /// and gets the new protections automatically -- see
    /// `auditmcp-phase-3.5-chain-hardening.md`.
    #[serde(default)]
    pub chain: ChainConfig,
    #[serde(default)]
    pub heartbeat: HeartbeatConfig,
    #[serde(default)]
    pub anchor: AnchorConfig,
}

#[derive(Debug, Default, Deserialize)]
pub struct ChainConfig {
    /// Path to the HMAC root key file. `~` expands to the home directory.
    /// Empty means a per-database file under the platform state directory;
    /// `Config::load` resolves that default before returning.
    #[serde(default)]
    pub key_path: String,
}

impl ChainConfig {
    pub fn resolved_key_path(&self) -> anyhow::Result<std::path::PathBuf> {
        crate::keys::expand_tilde(&self.key_path)
    }
}

#[derive(Debug, Deserialize)]
pub struct HeartbeatConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_heartbeat_cadence_min")]
    pub cadence_min_secs: u64,
    #[serde(default = "default_heartbeat_cadence_max")]
    pub cadence_max_secs: u64,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        HeartbeatConfig {
            enabled: true,
            cadence_min_secs: default_heartbeat_cadence_min(),
            cadence_max_secs: default_heartbeat_cadence_max(),
        }
    }
}

fn default_heartbeat_cadence_min() -> u64 {
    30
}
fn default_heartbeat_cadence_max() -> u64 {
    90
}

#[derive(Debug, Deserialize)]
pub struct AnchorConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Empty means a per-database file under the platform state directory;
    /// `Config::load` resolves that default before returning.
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_anchor_cadence")]
    pub cadence_secs: u64,
}

impl Default for AnchorConfig {
    fn default() -> Self {
        AnchorConfig {
            enabled: true,
            path: String::new(),
            cadence_secs: default_anchor_cadence(),
        }
    }
}

fn default_anchor_cadence() -> u64 {
    300
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Default, Deserialize)]
pub struct TargetConfig {
    /// Target MCP server command. Used when `auditmcp run` is invoked with
    /// no trailing `-- <command...>`; trailing args, when present, take
    /// precedence (see `Config::resolve_target`). Optional so a config can
    /// rely entirely on trailing args.
    #[serde(default)]
    pub command: Vec<String>,
    /// Logged into every stdio row's `server_name` column. Optional; falls
    /// back to the target executable/program basename (case-folded on
    /// Windows only). Setting
    /// it explicitly matters when different servers share one db_path and
    /// launch through the same interpreter or package shim.
    pub server_name: Option<String>,
}

/// One HTTP upstream and the loopback port that mirrors it.
///
/// Each listener is an origin-level mirror of exactly one upstream: every
/// path and method is forwarded unchanged. That is deliberate rather than
/// path-prefix routing under a single port, because OAuth discovery derives
/// `.well-known/oauth-protected-resource` from the URL the client is
/// talking to — a path transform there would mean a second place where the
/// proxy rewrites traffic, and one deliberate break of transparency (the
/// legacy `endpoint` event) is the limit.
#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    /// Recorded in every row's `server_name`. Must be unique: two servers
    /// sharing a name would make their rows indistinguishable in the log,
    /// which is the exact confusion `server_name` exists to prevent.
    pub name: String,
    /// Upstream MCP server origin, e.g. `https://mcp.example.com/mcp`.
    pub upstream: String,
    /// Loopback address to bind. Required rather than defaulted, so two
    /// servers can never silently collide on one port. The documented
    /// convention is to start at 8787 and count upward.
    pub listen: String,
    /// How long to wait for an upstream's response HEADERS before giving
    /// up on that request (the registered call is then recorded as a
    /// timeout when its connection closes). Body streaming is never
    /// subject to this: a long-lived SSE stream is normal traffic, not a
    /// stall. Defaults to 60s; hyper's client itself configures none.
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Origins accepted on inbound requests. Defaults to loopback only.
    #[serde(default)]
    pub allowed_origins: Option<Vec<String>>,
}

fn default_request_timeout_secs() -> u64 {
    60
}

#[derive(Debug, Deserialize)]
pub struct LoggingConfig {
    pub db_path: String,
    #[serde(default = "default_tier")]
    pub default_tier: Tier,
    #[serde(default)]
    pub tool_overrides: HashMap<String, Tier>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Minimal,
    Standard,
    Full,
}

fn default_tier() -> Tier {
    Tier::Minimal
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        if path.as_os_str().is_empty() {
            let db_path = crate::paths::default_db_path()?;
            let key_path = crate::paths::default_key_path(&db_path)?;
            let anchor_path = crate::paths::default_anchor_path(&db_path)?;
            let config = Config {
                target: TargetConfig::default(),
                server: Vec::new(),
                logging: LoggingConfig {
                    db_path: db_path.to_string_lossy().into_owned(),
                    default_tier: default_tier(),
                    tool_overrides: HashMap::new(),
                },
                chain: ChainConfig {
                    key_path: key_path.to_string_lossy().into_owned(),
                },
                heartbeat: HeartbeatConfig::default(),
                anchor: AnchorConfig {
                    path: anchor_path.to_string_lossy().into_owned(),
                    ..AnchorConfig::default()
                },
            };
            config.validate().map_err(|e| anyhow::anyhow!(e))?;
            return Ok(config);
        }

        let raw = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("failed to read config file {}: {e}", path.display()))?;
        let mut config: Config = toml::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("failed to parse config file {}: {e}", path.display()))?;
        config
            .validate()
            .map_err(|e| anyhow::anyhow!("invalid config file {}: {e}", path.display()))?;
        let absolute_config_path = std::path::absolute(path)?;
        let config_dir = absolute_config_path
            .parent()
            .unwrap_or_else(|| Path::new("."));
        let db_path = crate::paths::resolve_config_path(&config.logging.db_path, config_dir)?;
        config.logging.db_path = db_path.to_string_lossy().into_owned();

        let key_path = if config.chain.key_path.is_empty() {
            crate::paths::default_key_path(&db_path)?
        } else {
            crate::paths::resolve_config_path(&config.chain.key_path, config_dir)?
        };
        config.chain.key_path = key_path.to_string_lossy().into_owned();

        let anchor_path = if config.anchor.path.is_empty() {
            crate::paths::default_anchor_path(&db_path)?
        } else {
            crate::paths::resolve_config_path(&config.anchor.path, config_dir)?
        };
        config.anchor.path = anchor_path.to_string_lossy().into_owned();

        Ok(config)
    }

    /// Checks every user-controlled value before paths are resolved or any
    /// listener, child process, writer, or timer starts.
    ///
    /// All of these are startup errors rather than runtime surprises: a
    /// duplicate name silently merges two servers' rows, a duplicate port
    /// fails on the second bind after the first is already serving, and a
    /// non-loopback bind turns a single-user audit tool into an
    /// unauthenticated open proxy to someone's MCP servers.
    fn validate(&self) -> Result<(), String> {
        if self.logging.db_path.trim().is_empty() {
            return Err("[logging].db_path cannot be empty".to_string());
        }
        if !self.chain.key_path.is_empty() && self.chain.key_path.trim().is_empty() {
            return Err("[chain].key_path cannot contain only whitespace".to_string());
        }
        if !self.anchor.path.is_empty() && self.anchor.path.trim().is_empty() {
            return Err("[anchor].path cannot contain only whitespace".to_string());
        }
        if self.heartbeat.cadence_min_secs == 0 || self.heartbeat.cadence_max_secs == 0 {
            return Err("heartbeat cadence values must be greater than zero".to_string());
        }
        if self.heartbeat.cadence_min_secs > self.heartbeat.cadence_max_secs {
            return Err(format!(
                "[heartbeat].cadence_min_secs ({}) cannot exceed cadence_max_secs ({})",
                self.heartbeat.cadence_min_secs, self.heartbeat.cadence_max_secs
            ));
        }
        if self.anchor.cadence_secs == 0 {
            return Err("[anchor].cadence_secs must be greater than zero".to_string());
        }
        if self
            .target
            .server_name
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err("[target].server_name cannot be empty".to_string());
        }
        if self
            .logging
            .tool_overrides
            .keys()
            .any(|name| name.trim().is_empty())
        {
            return Err("[logging.tool_overrides] cannot contain an empty tool name".to_string());
        }

        let mut names = HashSet::new();
        let mut addrs = HashSet::new();

        for s in &self.server {
            if s.name.trim().is_empty() {
                return Err("a [[server]] has an empty name".to_string());
            }
            if !names.insert(s.name.as_str()) {
                return Err(format!(
                    "two [[server]] entries are both named '{}'; their rows would be \
                     indistinguishable in the log",
                    s.name
                ));
            }
            if s.request_timeout_secs == 0 {
                return Err(format!(
                    "[[server]] '{}' has request_timeout_secs = 0; it must be greater than zero",
                    s.name
                ));
            }

            let addr = s.socket_addr()?;
            if !addr.ip().is_loopback() {
                return Err(format!(
                    "[[server]] '{}' listens on {}, which is not a loopback address. \
                     auditmcp has no authentication, so binding beyond localhost would \
                     expose your MCP servers to anything that can reach this host.",
                    s.name, addr
                ));
            }
            if !addrs.insert(addr) {
                return Err(format!(
                    "[[server]] '{}' reuses listen address {}; each server needs its own port",
                    s.name, addr
                ));
            }

            s.upstream_uri()?;
        }
        Ok(())
    }

    /// The validated HTTP servers, for `serve`. Empty is an error here
    /// rather than a process that binds nothing and looks healthy.
    pub fn http_servers(&self) -> anyhow::Result<&[ServerConfig]> {
        if self.server.is_empty() {
            return Err(anyhow::anyhow!(
                "no [[server]] entries in the config: `serve` needs at least one \
                 upstream to mirror. (Proxying a stdio server is `auditmcp run`.)"
            ));
        }
        Ok(&self.server)
    }

    pub fn tier_for_tool(&self, tool_name: &str) -> Tier {
        self.logging
            .tool_overrides
            .get(tool_name)
            .copied()
            .unwrap_or(self.logging.default_tier)
    }

    /// Resolves which command to launch as the target MCP server.
    ///
    /// CLI trailing args win when given, so an explicit
    /// `-- python server.py` always overrides whatever the config says and
    /// the pre-existing invocation style keeps working unchanged. Falling
    /// back to `[target].command` is what makes a bare
    /// `auditmcp run --config config.toml` work. An empty result from both
    /// is an error rather than a silent no-op: there is nothing to proxy.
    pub fn resolve_target(&self, cli_target: Vec<String>) -> anyhow::Result<Vec<String>> {
        if !cli_target.is_empty() {
            return Ok(cli_target);
        }
        if !self.target.command.is_empty() {
            return Ok(self.target.command.clone());
        }
        Err(anyhow::anyhow!(
            "no target command: pass one after `--` (e.g. `-- python server.py`) \
             or set [target].command in the config file"
        ))
    }

    /// The name logged into stdio rows, in precedence order:
    ///
    /// 1. An explicit `--server-name` on the `run` command line, when
    ///    given. This is the escape hatch for servers that launch through
    ///    a shared interpreter or package manager (`uv`, `python`, `npx`,
    ///    `docker`, ...), where the program basename names the launcher
    ///    rather than the server and several distinct servers would
    ///    otherwise share one identity.
    /// 2. The config's explicit `[target].server_name`, when set.
    /// 3. The executable/program basename. Path separators are normalized
    ///    on every platform; basename case is normalized only on Windows,
    ///    where executable identity is case-insensitive.
    ///
    /// The explicit names (CLI and config) are stored verbatim -- no
    /// trimming, no case folding -- exactly as the user wrote them. Only
    /// the basename fallback is normalized, because it is derived, not
    /// chosen.
    pub fn server_name_for(&self, cli_server_name: Option<&str>, program: &str) -> String {
        if let Some(name) = cli_server_name {
            return name.to_string();
        }
        self.target.server_name.clone().unwrap_or_else(|| {
            let basename = program
                .rsplit(['/', '\\'])
                .find(|part| !part.is_empty())
                .unwrap_or(program);
            #[cfg(windows)]
            {
                basename.to_lowercase()
            }
            #[cfg(not(windows))]
            {
                basename.to_string()
            }
        })
    }
}

impl ServerConfig {
    pub fn socket_addr(&self) -> Result<SocketAddr, String> {
        self.listen.parse::<SocketAddr>().map_err(|e| {
            format!(
                "[[server]] '{}' has an unparseable listen address '{}': {e} \
                 (expected e.g. \"127.0.0.1:8787\")",
                self.name, self.listen
            )
        })
    }

    /// The upstream as a URI, checked for the parts the proxy actually
    /// needs: a scheme it can speak and a host to connect to.
    pub fn upstream_uri(&self) -> Result<http::Uri, String> {
        let uri: http::Uri = self.upstream.parse().map_err(|e| {
            format!(
                "[[server]] '{}' has an unparseable upstream '{}': {e}",
                self.name, self.upstream
            )
        })?;
        match uri.scheme_str() {
            Some("http") | Some("https") => {}
            other => {
                return Err(format!(
                    "[[server]] '{}' upstream '{}' has scheme {:?}; expected http or https",
                    self.name, self.upstream, other
                ))
            }
        }
        if uri.authority().is_none() {
            return Err(format!(
                "[[server]] '{}' upstream '{}' has no host",
                self.name, self.upstream
            ));
        }
        Ok(uri)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_config_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "auditmcp_config_{label}_{}.toml",
            uuid::Uuid::new_v4()
        ))
    }

    const MINIMAL_TOML: &str = r#"
[target]
command = ["python", "server.py"]

[logging]
db_path = "./test.db"
"#;

    /// Backward compatibility: a config written before `server_name`
    /// existed (the field absent entirely) must still parse, and must fall
    /// back to a platform-appropriate program basename.
    #[test]
    fn config_without_server_name_falls_back_to_program_name() {
        let config: Config = toml::from_str(MINIMAL_TOML).unwrap();
        assert_eq!(config.target.server_name, None);
        assert_eq!(config.server_name_for(None, "python"), "python");
    }

    #[cfg(windows)]
    #[test]
    fn windows_path_spellings_and_bare_executable_share_a_logical_name() {
        let config: Config = toml::from_str(MINIMAL_TOML).unwrap();
        let backslash = config.server_name_for(None, r"C:\Users\Alice\Tools\Ghidra-MCP.EXE");
        let forwardslash = config.server_name_for(None, "c:/users/alice/tools/ghidra-mcp.exe");
        let basename = config.server_name_for(None, "ghidra-mcp.exe");
        assert_eq!(backslash, "ghidra-mcp.exe");
        assert_eq!(backslash, forwardslash);
        assert_eq!(backslash, basename);
    }

    #[cfg(not(windows))]
    #[test]
    fn case_sensitive_platforms_preserve_executable_basename_case() {
        let config: Config = toml::from_str(MINIMAL_TOML).unwrap();
        let upper = config.server_name_for(None, "/usr/local/bin/Ghidra-MCP");
        let lower = config.server_name_for(None, "/usr/local/bin/ghidra-mcp");
        assert_eq!(upper, "Ghidra-MCP");
        assert_eq!(lower, "ghidra-mcp");
        assert_ne!(upper, lower);
    }

    #[test]
    fn default_identity_comes_from_the_original_npx_program_not_cmd_wrapper() {
        let config: Config = toml::from_str(MINIMAL_TOML).unwrap();
        // `run` computes identity before `maybe_wrap_windows_shim` turns
        // this target into `cmd /c <npx.cmd> ...` on Windows.
        assert_eq!(config.server_name_for(None, "npx"), "npx");
        assert_ne!(config.server_name_for(None, "cmd"), "npx");
    }

    fn servers_toml(body: &str) -> Result<Config, String> {
        let cfg: Config =
            toml::from_str(&format!("{body}\n[logging]\ndb_path = './t.db'\n")).unwrap();
        cfg.validate()?;
        Ok(cfg)
    }

    /// A config that only describes HTTP servers must not need an empty
    /// `[target]` section to satisfy the parser.
    #[test]
    fn config_without_target_section_parses() {
        let cfg = servers_toml(
            "[[server]]\nname='a'\nupstream='http://x.test/mcp'\nlisten='127.0.0.1:8787'",
        )
        .unwrap();
        assert!(cfg.target.command.is_empty());
        assert_eq!(cfg.server.len(), 1);
    }

    /// And a config written before `[[server]]` existed keeps working.
    #[test]
    fn stdio_only_config_still_parses_and_has_no_servers() {
        let cfg: Config = toml::from_str(MINIMAL_TOML).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.server.is_empty());
        assert!(
            cfg.http_servers().is_err(),
            "serve needs at least one server"
        );
    }

    #[test]
    fn duplicate_server_names_are_rejected() {
        let err = servers_toml(
            "[[server]]\nname='dup'\nupstream='http://a.test'\nlisten='127.0.0.1:8787'\n\
             [[server]]\nname='dup'\nupstream='http://b.test'\nlisten='127.0.0.1:8788'",
        )
        .unwrap_err();
        assert!(err.contains("both named 'dup'"), "{err}");
    }

    #[test]
    fn duplicate_listen_addresses_are_rejected() {
        let err = servers_toml(
            "[[server]]\nname='a'\nupstream='http://a.test'\nlisten='127.0.0.1:8787'\n\
             [[server]]\nname='b'\nupstream='http://b.test'\nlisten='127.0.0.1:8787'",
        )
        .unwrap_err();
        assert!(err.contains("reuses listen address"), "{err}");
    }

    /// auditmcp has no authentication, so a non-loopback bind would be an
    /// open proxy to the user's MCP servers.
    #[test]
    fn non_loopback_listen_addresses_are_refused() {
        for addr in ["0.0.0.0:8787", "192.168.1.10:8787", "[::]:8787"] {
            let err = servers_toml(&format!(
                "[[server]]\nname='a'\nupstream='http://a.test'\nlisten='{addr}'"
            ))
            .unwrap_err();
            assert!(err.contains("not a loopback address"), "{addr}: {err}");
        }
    }

    /// Both schemes are usable: https for remote servers, http because an
    /// upstream on loopback in cleartext is a normal local setup.
    #[test]
    fn http_and_https_upstreams_are_both_accepted() {
        for upstream in ["http://a.test/mcp", "https://a.test/mcp"] {
            servers_toml(&format!(
                "[[server]]\nname='a'\nupstream='{upstream}'\nlisten='127.0.0.1:8787'"
            ))
            .unwrap_or_else(|e| panic!("{upstream} should be accepted: {e}"));
        }
    }

    #[test]
    fn loopback_listen_addresses_are_accepted() {
        for addr in ["127.0.0.1:8787", "[::1]:8787", "127.0.0.2:9000"] {
            servers_toml(&format!(
                "[[server]]\nname='a'\nupstream='http://a.test'\nlisten='{addr}'"
            ))
            .unwrap_or_else(|e| panic!("{addr} should be accepted: {e}"));
        }
    }

    #[test]
    fn unusable_upstreams_are_rejected_with_a_reason() {
        let cases = [
            ("not a url", "unparseable"),
            ("ftp://a.test", "expected http"),
            ("/just/a/path", "expected http"),
        ];
        for (upstream, expected) in cases {
            let err = servers_toml(&format!(
                "[[server]]\nname='a'\nupstream='{upstream}'\nlisten='127.0.0.1:8787'"
            ))
            .unwrap_err();
            assert!(err.contains(expected), "{upstream}: got {err}");
        }
    }

    #[test]
    fn invalid_operational_values_are_rejected_before_startup() {
        let cases = [
            ("[logging]\ndb_path = ''\n", "db_path"),
            (
                "[logging]\ndb_path = './a.db'\n[heartbeat]\ncadence_min_secs = 0\n",
                "greater than zero",
            ),
            (
                "[logging]\ndb_path = './a.db'\n[heartbeat]\ncadence_min_secs = 90\ncadence_max_secs = 30\n",
                "cannot exceed",
            ),
            (
                "[logging]\ndb_path = './a.db'\n[anchor]\ncadence_secs = 0\n",
                "anchor",
            ),
            (
                "[target]\nserver_name = '  '\n[logging]\ndb_path = './a.db'\n",
                "server_name",
            ),
            (
                "[[server]]\nname = 'a'\nupstream = 'http://a.test'\nlisten = '127.0.0.1:8787'\nrequest_timeout_secs = 0\n[logging]\ndb_path = './a.db'\n",
                "request_timeout_secs",
            ),
        ];

        for (raw, expected) in cases {
            let config: Config = toml::from_str(raw).unwrap();
            let err = config.validate().unwrap_err();
            assert!(err.contains(expected), "expected {expected:?} in {err:?}");
        }
    }

    #[test]
    fn cli_trailing_args_win_over_config_command() {
        let config: Config = toml::from_str(MINIMAL_TOML).unwrap();
        let resolved = config
            .resolve_target(vec!["node".into(), "other.js".into()])
            .unwrap();
        assert_eq!(resolved, vec!["node", "other.js"]);
    }

    #[test]
    fn config_command_used_when_no_trailing_args() {
        let config: Config = toml::from_str(MINIMAL_TOML).unwrap();
        let resolved = config.resolve_target(vec![]).unwrap();
        assert_eq!(resolved, vec!["python", "server.py"]);
    }

    #[test]
    fn configless_defaults_are_fully_resolved() {
        let config = Config::load(Path::new("")).unwrap();
        assert!(Path::new(&config.logging.db_path).is_absolute());
        assert!(Path::new(&config.chain.key_path).is_absolute());
        assert!(Path::new(&config.anchor.path).is_absolute());
        assert!(config.target.command.is_empty());
    }

    #[test]
    fn relative_state_paths_are_resolved_from_the_config_directory() {
        let config_path = temp_config_path("relative_paths");
        let config_dir = config_path.parent().unwrap();
        std::fs::write(
            &config_path,
            "[logging]\ndb_path = './data/audit.db'\n\
             [chain]\nkey_path = './private/audit.key'\n\
             [anchor]\npath = './witness/anchor.log'\n",
        )
        .unwrap();

        let config = Config::load(&config_path).unwrap();
        assert_eq!(
            Path::new(&config.logging.db_path),
            config_dir.join("data/audit.db")
        );
        assert_eq!(
            Path::new(&config.chain.key_path),
            config_dir.join("private/audit.key")
        );
        assert_eq!(
            Path::new(&config.anchor.path),
            config_dir.join("witness/anchor.log")
        );
        let _ = std::fs::remove_file(config_path);
    }

    #[test]
    fn omitted_key_and_anchor_paths_are_unique_per_database() {
        let config_a = temp_config_path("db_a");
        let config_b = temp_config_path("db_b");
        std::fs::write(&config_a, "[logging]\ndb_path = './a.db'\n").unwrap();
        std::fs::write(&config_b, "[logging]\ndb_path = './b.db'\n").unwrap();

        let a = Config::load(&config_a).unwrap();
        let b = Config::load(&config_b).unwrap();
        assert_ne!(a.chain.key_path, b.chain.key_path);
        assert_ne!(a.anchor.path, b.anchor.path);

        let _ = std::fs::remove_file(config_a);
        let _ = std::fs::remove_file(config_b);
    }

    /// Both sources empty is a hard error, not a silent no-op: there would
    /// be no server to proxy and nothing to audit.
    #[test]
    fn no_target_anywhere_is_an_error() {
        let raw = r#"
[target]

[logging]
db_path = "./test.db"
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert!(config.resolve_target(vec![]).is_err());
    }

    #[test]
    fn explicit_server_name_overrides_program_name() {
        let raw = r#"
[target]
command = ["python", "server.py"]
server_name = "Vault_Reader"

[logging]
db_path = "./test.db"
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert_eq!(
            config.server_name_for(None, r"C:\path\python.EXE"),
            "Vault_Reader"
        );
    }

    /// The `run --server-name` flag is the top of the precedence order: it
    /// beats both the config name and the program basename. This is the
    /// Blender case -- `uv run blender-mcp` would otherwise log every row
    /// under the launcher's name, `uv`.
    #[test]
    fn cli_server_name_beats_config_server_name_and_basename() {
        let raw = r#"
[target]
command = ["uv", "run", "blender-mcp"]
server_name = "from-config"

[logging]
db_path = "./test.db"
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert_eq!(
            config.server_name_for(Some("blender-mcp"), "uv"),
            "blender-mcp"
        );
    }

    #[test]
    fn cli_server_name_beats_program_basename_without_config_name() {
        let config: Config = toml::from_str(MINIMAL_TOML).unwrap();
        assert_eq!(
            config.server_name_for(Some("blender-mcp"), "uv"),
            "blender-mcp"
        );
    }

    /// The config name still wins over the basename when no CLI flag is
    /// given -- the flag adds a layer on top, it does not replace the
    /// existing config behavior.
    #[test]
    fn config_server_name_still_beats_basename_without_cli_flag() {
        let raw = r#"
[target]
command = ["uv", "run", "blender-mcp"]
server_name = "from-config"

[logging]
db_path = "./test.db"
"#;
        let config: Config = toml::from_str(raw).unwrap();
        assert_eq!(config.server_name_for(None, "uv"), "from-config");
    }

    /// An explicit name is stored verbatim -- no trimming, no case
    /// folding -- exactly as the user wrote it, whether it came from the
    /// CLI or the config. Only the derived basename fallback is
    /// normalized (on Windows).
    #[test]
    fn explicit_cli_name_is_stored_verbatim() {
        let config: Config = toml::from_str(MINIMAL_TOML).unwrap();
        assert_eq!(
            config.server_name_for(Some("Blender_MCP"), "uv"),
            "Blender_MCP"
        );
    }
}
