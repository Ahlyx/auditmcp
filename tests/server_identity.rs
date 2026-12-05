//! `run --server-name`: the explicit CLI server-identity override.
//!
//! Covers the precedence order (CLI > config `[target].server_name` >
//! program basename), attribution of tool-call rows and synthetic events,
//! two servers sharing one launcher and one database, abandoned-session
//! recovery keeping the original session's identity, rejection of empty
//! names before startup, historical rows keeping their identity on an
//! existing database, and zero-config operation without a config file.

use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio::io::AsyncWriteExt;
use tokio::io::BufReader;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use uuid::Uuid;

const BINARY: &str = env!("CARGO_BIN_EXE_auditmcp");

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("auditmcp-identity-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct RunningProxy {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
}

struct Harness {
    /// None for the zero-config case: no `--config` is passed at all.
    config: Option<PathBuf>,
    db: PathBuf,
    /// Temp HOME for the zero-config case, so the default state paths
    /// stay inside the test directory instead of the real user profile.
    home: Option<PathBuf>,
    _dir: TestDir,
}

#[cfg(windows)]
fn python() -> &'static str {
    "python"
}

#[cfg(not(windows))]
fn python() -> &'static str {
    "python3"
}

fn toml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap()
}

fn make_harness(label: &str, config_server_name: Option<&str>) -> Harness {
    let dir = TestDir::new(label);
    let config = dir.0.join("config.toml");
    let db = dir.0.join("audit.db");
    let key = dir.0.join("chain.key");
    let target = match config_server_name {
        Some(name) => format!("[target]\nserver_name = {}\n", toml_string(name)),
        None => "[target]\n".to_string(),
    };
    let contents = format!(
        "{target}\n[logging]\ndb_path = {}\ndefault_tier = \"minimal\"\n\n[chain]\nkey_path = {}\n\n[heartbeat]\nenabled = true\ncadence_min_secs = 1\ncadence_max_secs = 1\n\n[anchor]\nenabled = false\n",
        toml_string(&db.to_string_lossy()),
        toml_string(&key.to_string_lossy())
    );
    std::fs::write(&config, contents).unwrap();
    Harness {
        config: Some(config),
        db,
        home: None,
        _dir: dir,
    }
}

/// Zero-config harness: no config file, so `run` uses the platform state
/// directory under a throwaway home. The expected database path must mirror
/// `paths::state_dir` per platform -- Windows uses
/// `%LOCALAPPDATA%\auditmcp`, macOS uses `~/Library/Application
/// Support/auditmcp`, and other Unix uses `$XDG_STATE_HOME/auditmcp`.
/// (`apply_configless_env` points the relevant variable at this temp dir.)
/// A fixed `.local/state` layout is Linux-only and breaks the test on
/// Windows and macOS, where the binary writes the database elsewhere.
fn make_configless_harness(label: &str) -> Harness {
    let dir = TestDir::new(label);
    #[cfg(target_os = "windows")]
    let db = dir.0.join("auditmcp").join("audit.db");
    #[cfg(target_os = "macos")]
    let db = dir
        .0
        .join("Library")
        .join("Application Support")
        .join("auditmcp")
        .join("audit.db");
    #[cfg(all(unix, not(target_os = "macos")))]
    let db = dir.0.join("auditmcp").join("audit.db");
    Harness {
        config: None,
        db,
        home: Some(dir.0.clone()),
        _dir: dir,
    }
}

/// Point the platform's state directory at the throwaway home, mirroring
/// `paths::state_dir`: Windows reads `%LOCALAPPDATA%`, macOS reads `$HOME`,
/// other Unix reads `$XDG_STATE_HOME`. Shared by the proxy spawn and the
/// `verify` invocation so both resolve the same default database.
fn apply_configless_env(command: &mut Command, home: &Path) {
    #[cfg(target_os = "windows")]
    command.env("LOCALAPPDATA", home);
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        command.env("HOME", home);
        command.env("XDG_STATE_HOME", home);
    }
    #[cfg(target_os = "macos")]
    command.env("HOME", home);
}

fn spawn_proxy(
    harness: &Harness,
    cli_server_name: Option<&str>,
    capture_stdout: bool,
) -> RunningProxy {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("test-fixtures")
        .join("fake_server.py");

    let mut command = Command::new(BINARY);
    command.arg("run");
    if let Some(name) = cli_server_name {
        command.arg("--server-name").arg(name);
    }
    if let Some(config) = &harness.config {
        command.arg("--config").arg(config);
    } else if let Some(home) = &harness.home {
        // Keep the default state paths inside the test directory.
        apply_configless_env(&mut command, home);
    }
    command
        .arg("--")
        .arg(python())
        .arg(fixture)
        .stdin(Stdio::piped())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().unwrap();
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    RunningProxy {
        child,
        stdin,
        stdout,
    }
}

/// Sends one `echo` tools/call and reads the forwarded response back, so
/// the test proves both the audit row and transparent forwarding.
async fn echo_and_read_response(
    running: &mut RunningProxy,
    id: u64,
    text: &str,
) -> serde_json::Value {
    running
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "echo", "arguments": { "text": text } }
            })
            .to_string()
            .as_bytes(),
        )
        .await
        .unwrap();
    running
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"\n")
        .await
        .unwrap();
    let mut stdout = BufReader::new(running.stdout.take().unwrap());
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(5), stdout.read_line(&mut response))
        .await
        .expect("proxy did not forward the echo response")
        .unwrap();
    // Hand the reader back so a second call can use it.
    running.stdout = Some(stdout.into_inner());
    serde_json::from_str(&response).expect("forwarded response must remain valid JSON")
}

async fn wait_for_row(db: &Path, tool_name: &str, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        loop {
            if db.exists() {
                if let Ok(conn) = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
                {
                    let found: bool = conn
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM tool_calls WHERE tool_name = ?1)",
                            [tool_name],
                            |row| row.get(0),
                        )
                        .unwrap_or(false);
                    if found {
                        return;
                    }
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {tool_name} in {}", db.display()));
}

async fn wait_for_start_count(db: &Path, count: usize, timeout: Duration) {
    tokio::time::timeout(timeout, async {
        loop {
            if db.exists() {
                if let Ok(conn) = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
                {
                    let found: i64 = conn
                        .query_row(
                            "SELECT COUNT(*) FROM tool_calls WHERE tool_name = '__session_start'",
                            [],
                            |row| row.get(0),
                        )
                        .unwrap_or(0);
                    if found as usize >= count {
                        return;
                    }
                }
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for {count} session starts in {}",
            db.display()
        )
    });
}

/// (tool_name, server_name, session_id) for every row, in chain order.
fn rows(db: &Path) -> Vec<(String, Option<String>, String)> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut statement = conn
        .prepare("SELECT tool_name, server_name, session_id FROM tool_calls ORDER BY id")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn session_ids(db: &Path, tool_name: &str) -> Vec<String> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mut statement = conn
        .prepare("SELECT session_id FROM tool_calls WHERE tool_name = ?1 ORDER BY id")
        .unwrap();
    statement
        .query_map([tool_name], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

async fn assert_verify(harness: &Harness) {
    let mut command = Command::new(BINARY);
    command.arg("verify");
    if let Some(config) = &harness.config {
        command.arg("--config").arg(config);
    } else if let Some(home) = &harness.home {
        apply_configless_env(&mut command, home);
    }
    let output = command.output().await.unwrap();
    assert!(
        output.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn close_cleanly(mut running: RunningProxy) {
    drop(running.stdin.take());
    let output = tokio::time::timeout(Duration::from_secs(8), running.child.wait_with_output())
        .await
        .expect("proxy did not complete clean EOF shutdown")
        .unwrap();
    assert!(
        output.status.success(),
        "proxy stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The Blender case end to end: the config names one server, the CLI flag
/// names another, and every row -- tool call, session start, heartbeat,
/// session end -- carries the CLI name. The echoed response coming back
/// through the proxy proves forwarding was untouched.
#[tokio::test]
async fn cli_server_name_overrides_config_and_names_every_row() {
    let harness = make_harness("cli-over-config", Some("from-config"));
    let mut running = spawn_proxy(&harness, Some("blender-mcp"), true);
    wait_for_row(&harness.db, "__session_start", Duration::from_secs(5)).await;
    wait_for_row(&harness.db, "__heartbeat", Duration::from_secs(5)).await;

    let response = echo_and_read_response(&mut running, 1, "hello").await;
    assert_eq!(response["id"], 1);
    assert_eq!(
        response["result"]["content"][0]["text"], "hello",
        "the echo response must be forwarded byte-faithful, not just logged"
    );

    close_cleanly(running).await;
    let rows = rows(&harness.db);
    assert!(
        rows.len() >= 4,
        "expected start + heartbeat + echo + end, got {rows:?}"
    );
    assert!(
        rows.iter()
            .all(|row| row.1.as_deref() == Some("blender-mcp")),
        "every row must carry the CLI identity, got {rows:?}"
    );
    for tool in ["__session_start", "__heartbeat", "echo", "__session_end"] {
        assert!(
            rows.iter().any(|row| row.0 == tool),
            "missing {tool} row in {rows:?}"
        );
    }
    assert_verify(&harness).await;
}

/// Without the flag, the existing config behavior is unchanged.
#[tokio::test]
async fn config_server_name_used_when_no_cli_flag() {
    let harness = make_harness("config-only", Some("from-config"));
    let mut running = spawn_proxy(&harness, None, true);
    wait_for_row(&harness.db, "__session_start", Duration::from_secs(5)).await;
    wait_for_row(&harness.db, "__heartbeat", Duration::from_secs(5)).await;

    let response = echo_and_read_response(&mut running, 1, "hello").await;
    assert_eq!(response["id"], 1);

    close_cleanly(running).await;
    let rows = rows(&harness.db);
    assert!(
        rows.iter()
            .all(|row| row.1.as_deref() == Some("from-config")),
        "every row must carry the config identity, got {rows:?}"
    );
    assert_verify(&harness).await;
}

/// With neither flag nor config name, the target executable's basename is
/// still the identity -- zero-config operation keeps working.
#[tokio::test]
async fn program_basename_is_the_fallback() {
    let harness = make_harness("basename", None);
    let mut running = spawn_proxy(&harness, None, false);
    wait_for_row(&harness.db, "__session_start", Duration::from_secs(5)).await;
    wait_for_row(&harness.db, "__heartbeat", Duration::from_secs(5)).await;

    running
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"text\":\"hi\"}}}\n",
        )
        .await
        .unwrap();
    close_cleanly(running).await;

    let rows = rows(&harness.db);
    assert!(
        rows.iter().all(|row| row.1.as_deref() == Some(python())),
        "every row must carry the launcher basename, got {rows:?}"
    );
    assert_verify(&harness).await;
}

/// Two proxies through the same launcher and fixture, sharing one
/// database, stay distinguishable by their explicit identities -- the
/// exact confusion the flag exists to prevent.
#[tokio::test]
async fn two_servers_through_the_same_launcher_keep_distinct_identities() {
    let harness = make_harness("two-servers", None);
    let mut a = spawn_proxy(&harness, Some("blender-mcp"), true);
    // Start the second proxy only after the first has written its session
    // start: two proxies racing genesis on a fresh database under a loaded
    // test runner is timing noise, and the property under test is the
    // attribution of two live sessions sharing one db, not startup order.
    wait_for_start_count(&harness.db, 1, Duration::from_secs(5)).await;
    let mut b = spawn_proxy(&harness, Some("ghidra-bridge"), true);
    wait_for_start_count(&harness.db, 2, Duration::from_secs(5)).await;

    let response_a = echo_and_read_response(&mut a, 1, "from-a").await;
    let response_b = echo_and_read_response(&mut b, 1, "from-b").await;
    assert_eq!(response_a["result"]["content"][0]["text"], "from-a");
    assert_eq!(response_b["result"]["content"][0]["text"], "from-b");

    close_cleanly(a).await;
    close_cleanly(b).await;

    let rows = rows(&harness.db);
    let echoes: Vec<_> = rows.iter().filter(|row| row.0 == "echo").collect();
    assert_eq!(echoes.len(), 2, "both calls must be logged: {rows:?}");
    assert_eq!(echoes[0].1.as_deref(), Some("blender-mcp"));
    assert_eq!(echoes[1].1.as_deref(), Some("ghidra-bridge"));
    let starts: Vec<_> = rows
        .iter()
        .filter(|row| row.0 == "__session_start")
        .collect();
    assert_eq!(starts.len(), 2);
    assert!(starts
        .iter()
        .any(|row| row.1.as_deref() == Some("blender-mcp")));
    assert!(starts
        .iter()
        .any(|row| row.1.as_deref() == Some("ghidra-bridge")));
    assert_verify(&harness).await;
}

/// A hard-killed session's recovery marker keeps the identity the session
/// actually ran under -- read back from its stored `__session_start`
/// row -- even when the recovering process runs under a different name.
/// The successor deliberately uses another `--server-name` so a
/// mis-attribution to the live process would be visible.
#[tokio::test]
async fn abandoned_session_recovery_keeps_the_original_cli_identity() {
    let harness = make_harness("recovery-identity", None);
    let mut killed = spawn_proxy(&harness, Some("blender-mcp"), false);
    wait_for_row(&harness.db, "__session_start", Duration::from_secs(5)).await;
    let killed_session = session_ids(&harness.db, "__session_start")[0].clone();

    killed.child.start_kill().unwrap();
    let _ = killed.child.wait().await;
    drop(killed.stdin.take());
    assert!(!rows(&harness.db)
        .iter()
        .any(|row| row.0 == "__session_end" && row.2 == killed_session));

    let successor = spawn_proxy(&harness, Some("successor"), false);
    wait_for_row(&harness.db, "__session_abandoned", Duration::from_secs(5)).await;
    wait_for_start_count(&harness.db, 2, Duration::from_secs(5)).await;

    let abandoned: Vec<_> = rows(&harness.db)
        .into_iter()
        .filter(|row| row.0 == "__session_abandoned")
        .collect();
    assert_eq!(abandoned.len(), 1, "exactly one recovery marker");
    assert_eq!(
        abandoned[0].2, killed_session,
        "the marker belongs to the killed session"
    );
    assert_eq!(
        abandoned[0].1.as_deref(),
        Some("blender-mcp"),
        "the marker must keep the killed session's identity, not the successor's"
    );

    close_cleanly(successor).await;
    assert_verify(&harness).await;
}

/// An empty or whitespace-only name is a startup error, not a session
/// that logs under a blank identity: clap rejects it before the config
/// loads, so no database is created.
#[tokio::test]
async fn empty_cli_server_name_is_rejected_before_startup() {
    for bad in ["", "   "] {
        let harness = make_harness("empty-name", Some("from-config"));
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test-fixtures")
            .join("fake_server.py");
        let output = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new(BINARY)
                .arg("run")
                .arg("--server-name")
                .arg(bad)
                .arg("--config")
                .arg(harness.config.as_ref().unwrap())
                .arg("--")
                .arg(python())
                .arg(fixture)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .expect("rejected invocation must exit promptly")
        .unwrap();
        assert!(
            !output.status.success(),
            "empty server name {bad:?} must fail startup"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("server name cannot be empty"),
            "rejection must name the problem: {stderr}"
        );
        assert!(
            !harness.db.exists(),
            "a rejected startup must not create a database"
        );
    }
}

/// Upgrading to the flag must not rewrite history: rows written before
/// it was adopted keep the basename identity, new rows carry the flag,
/// and the combined chain still verifies.
#[tokio::test]
async fn historical_rows_keep_their_identity_after_adopting_cli_flag() {
    let harness = make_harness("historical", None);

    let mut first = spawn_proxy(&harness, None, false);
    wait_for_row(&harness.db, "__session_start", Duration::from_secs(5)).await;
    first
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"text\":\"before\"}}}\n",
        )
        .await
        .unwrap();
    close_cleanly(first).await;

    let mut second = spawn_proxy(&harness, Some("blender-mcp"), false);
    wait_for_start_count(&harness.db, 2, Duration::from_secs(5)).await;
    second
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"text\":\"after\"}}}\n",
        )
        .await
        .unwrap();
    close_cleanly(second).await;

    let rows = rows(&harness.db);
    let echoes: Vec<_> = rows.iter().filter(|row| row.0 == "echo").collect();
    assert_eq!(echoes.len(), 2, "both phases must be logged: {rows:?}");
    assert_eq!(
        echoes[0].1.as_deref(),
        Some(python()),
        "the pre-flag row keeps its basename identity"
    );
    assert_eq!(
        echoes[1].1.as_deref(),
        Some("blender-mcp"),
        "the post-flag row carries the explicit identity"
    );
    let starts: Vec<_> = rows
        .iter()
        .filter(|row| row.0 == "__session_start")
        .collect();
    assert_eq!(starts[0].1.as_deref(), Some(python()));
    assert_eq!(starts[1].1.as_deref(), Some("blender-mcp"));
    assert_verify(&harness).await;
}

/// Zero-config: no config file at all, identity purely from the flag.
/// No heartbeat wait here: without a config the cadence defaults to
/// 30-90s, so a heartbeat is not due inside the test window. Heartbeat
/// attribution itself is covered by the config-based tests above, which
/// run a 1s cadence.
#[tokio::test]
async fn cli_server_name_works_without_a_config_file() {
    let harness = make_configless_harness("no-config");
    let mut running = spawn_proxy(&harness, Some("blender-mcp"), false);
    wait_for_row(&harness.db, "__session_start", Duration::from_secs(5)).await;

    running
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"text\":\"hi\"}}}\n",
        )
        .await
        .unwrap();
    close_cleanly(running).await;

    let rows = rows(&harness.db);
    assert!(
        !rows.is_empty(),
        "zero-config run must log rows to the default db"
    );
    assert!(
        rows.iter()
            .all(|row| row.1.as_deref() == Some("blender-mcp")),
        "every row must carry the CLI identity, got {rows:?}"
    );
    assert_verify(&harness).await;
}
