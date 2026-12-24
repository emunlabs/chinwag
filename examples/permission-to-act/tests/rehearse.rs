#[test]
fn three_independent_receiver_invocations() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_room-light"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let host = if cfg!(target_os = "macos") {
        "Mac"
    } else {
        "host"
    };
    assert!(text.contains(&format!("Simulated lamp on this {host}")));
    assert_eq!(text.matches("● ONE FLASH").count(), 1);
    assert_eq!(text.matches("○ OFF").count(), 2);
    assert!(text.contains("PASS   /"));
}

#[test]
fn usage_lists_all_field_commands_without_running_them() {
    let commands = [
        "provision",
        "prepare",
        "enroll",
        "pack",
        "approve",
        "approve-pi",
        "approve-pico",
        "apply",
        "apply-pi",
        "apply-pico",
        "verify",
        "inspect",
        "inspect-json",
    ];
    let dir = tempfile::tempdir().unwrap();
    for (arg, code) in [("unknown", 64), ("approve-pico", 4)] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_room-light"))
            .current_dir(dir.path())
            .arg(arg)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code));
        assert!(output.stdout.is_empty());
        let text = String::from_utf8(output.stderr).unwrap();
        assert!(text.contains(&commands.join(", ")));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
