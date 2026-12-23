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
