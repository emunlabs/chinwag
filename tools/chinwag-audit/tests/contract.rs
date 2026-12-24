//! Frozen, public-only handoff from the field simulator. The expected bytes
//! come from the pre-extraction CLI, not a second call to this library.
use chinwag_audit::{Finding, audit};
use std::{path::Path, process::Command};

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/case"))
}

#[test]
fn library_and_command_match_the_recorded_case() {
    let expected = include_bytes!("case/complete.json");
    let path = root();
    let result = audit(
        &path.join("trust"),
        &path.join("request.json"),
        &[&path.join("first.json"), &path.join("replay.json")],
    );
    assert_eq!(result.exit_code(), 0);
    assert_eq!(result.finding(), Finding::Simulated);
    assert!(result.provenance_verified());
    assert_eq!(format!("{}\n", result.json()).as_bytes(), expected);
    let output = Command::new(env!("CARGO_BIN_EXE_chinwag-audit"))
        .current_dir(path)
        .args(["trust", "request.json", "first.json", "replay.json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, expected);
}

#[test]
fn order_and_copies_preserve_the_set_but_omissions_change_it() {
    let path = root();
    let first = path.join("first.json");
    let replay = path.join("replay.json");
    let verify = |files: &[&Path]| audit(&path.join("trust"), &path.join("request.json"), files);
    let both = verify(&[&first, &replay]);
    let copies = verify(&[&replay, &first, &replay]);
    let only = verify(&[&replay]);
    assert_eq!(only.json()["device_finding"], "CONSUMED");
    assert_eq!(only.json()["retry_allowed"], false);
    assert_eq!(only.json()["physical_outcome"], "UNKNOWN");
    assert_eq!(copies.json()["reports"]["duplicates"], 1);
    let inventory = &both.json()["evidence_inventory"];
    assert_eq!(inventory["global_completeness_proved"], false);
    // Independently produced with jq -cS .evidence_inventory and sha256sum.
    assert_eq!(
        both.inventory_sha256().as_deref(),
        Some("058f6d7b071a70c8fdc921a06130c7e8b85a9e818e464dd4a9b839ad3aac8d49")
    );
    assert_eq!(copies.inventory_sha256(), both.inventory_sha256());
    assert_ne!(only.inventory_sha256(), both.inventory_sha256());
    assert_eq!(inventory, &copies.json()["evidence_inventory"]);
    assert_ne!(inventory, &only.json()["evidence_inventory"]);
}

#[test]
fn invalid_evidence_never_leaks_a_partial_result() {
    let path = root();
    let first = path.join("first.json");
    let wrong = path.join("request.json");
    for reports in [
        vec![],
        vec![&first, &wrong],
        vec![&wrong, &first],
        vec![&first; 65],
    ] {
        let files: Vec<_> = reports.into_iter().map(|p| p.as_path()).collect();
        let result = audit(&path.join("trust"), &wrong, &files);
        assert_eq!(result.exit_code(), 4);
        assert_eq!(result.finding(), Finding::Invalid);
        assert!(!result.provenance_verified());
        assert_eq!(result.inventory_sha256(), None);
        assert_eq!(
            result.json(),
            &serde_json::json!({
                "device_finding":"INVALID","physical_outcome":"UNKNOWN","retry_allowed":false,
                "current_permission_asserted":false,"provenance_verified":false,"freshness_asserted":false
            })
        );
    }
}
