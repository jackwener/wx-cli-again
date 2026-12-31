use std::process::Command;

fn wx() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wx"));
    cmd.env_remove("WX_DAEMON_MODE").env_remove("WX_CLI_HOME");
    cmd
}

#[test]
fn profile_validation_precedes_dispatch() {
    for name in ["", ".", "..", "../a", "a/b", "a\\b", "con", "nul.txt", "a."] {
        let result = wx()
            .args(["--profile", name, "daemon", "status"])
            .output()
            .unwrap();
        assert!(!result.status.success(), "{name}");
    }
}

#[test]
fn mcp_preserves_profile_and_state_root() {
    let root = std::env::temp_dir().join("wx-profile-tests");
    let output = wx()
        .env("WX_CLI_HOME", &root)
        .args(["--profile", "work", "mcp", "--config"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let config: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let client = &config["mcpServers"]["wx-cli"];
    assert_eq!(
        client["args"],
        serde_json::json!(["--profile", "work", "mcp"])
    );
    assert_eq!(client["env"]["WX_CLI_HOME"], serde_json::json!(root));
}

#[test]
fn isolated_profiles_do_not_read_portable_config() {
    let root = std::env::temp_dir().join(format!("wx-profiles-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("config.json"), "{}").unwrap();
    let output = wx()
        .current_dir(&root)
        .env("WX_CLI_HOME", &root)
        .env("WX_DAEMON_MODE", "1")
        .env("WX_DAEMON_PROFILE", "test")
        .output()
        .unwrap();
    let expected = root.join("profiles").join("test").join("config.json");
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(expected.to_str().unwrap()),
        "{:?}",
        output.stderr
    );
    assert!(root.join("profiles").join("test").join("cache").is_dir());
    assert!(!root.join("cache").exists());
    std::fs::remove_dir_all(root).unwrap();
}
