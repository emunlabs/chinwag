//! Display a device-only inspection. Request fields remain claims.
use super::*;
use chinwag_audit::device::collect;
#[cfg(test)]
mod audit;
pub(super) fn run(dir: &Path, request: &Path, reports: &[&str], json: bool) -> Result<u8> {
    let Ok(s) = collect(dir, request, reports) else {
        // No attacker-controlled labels or partially verified summary on failure.
        if json {
            println!(
                "{}",
                serde_json::json!({"finding":"INVALID","physical_outcome":"UNKNOWN","retry_allowed":false})
            );
        } else {
            println!("INVALID EVIDENCE\nPhysical outcome UNKNOWN\nHOLD / do not retry");
        }
        return Ok(4);
    };
    if json {
        println!(
            "{}",
            serde_json::json!({"finding":s.finding(),"reports":s,"next_step":s.next_step(),
            "physical_outcome":"UNKNOWN","retry_allowed":false,"expiry_checked":false})
        );
    } else {
        println!("{}", s.text());
    }
    Ok(match s.finding() {
        "CONFLICT" | "HELD" | "MISSING" => 4,
        _ => 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chinwag_audit::device::Summary;

    #[test]
    fn signed_expiry_after_recording_spends_the_grant() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let key = SigningKey::<MlDsa65>::generate();
        let pin = key.verifying_key().to_public_key_der().map_err(|_| "pin")?;
        fs::write(dir.join("device.pub"), pin.as_bytes())?;
        fs::write(dir.join("target"), "unit-a")?;
        let request = dir.join("request");
        // Bind reports to opaque bytes so classification cannot rely on request claims.
        let raw = b"synthetic request";
        fs::write(&request, raw)?;
        let report = |recorded: u64, decision: &str| -> Result<String> {
            let path = dir.join(recorded.to_string());
            let signed = sign(
                &key,
                Report {
                    device: "unit-a".into(),
                    request_sha256: hash(raw),
                    recorded,
                    decision: decision.into(),
                },
            )?;
            fs::write(&path, wire(&signed)?)?;
            Ok(path.to_str().unwrap().into())
        };
        let window = report(1, "REFUSED TIME WINDOW")?;
        let expired = report(2, "REFUSED EXPIRED AFTER RECORDING")?;
        let replay = report(3, "REPLAY")?;
        let inspect = |files: &[&str]| collect(dir, &request, files);
        assert_eq!(inspect(&[&window])?.finding(), "REFUSED");
        assert_eq!(inspect(&[&expired])?.finding(), "CONSUMED");
        assert_eq!(run(dir, &request, &[&expired], true)?, 0);
        let summary = inspect(&[&expired, &replay, &window, &expired])?;
        assert_eq!(summary.finding(), "CONSUMED");
        let text = summary.text();
        assert!(text.contains("Refused after recording 1"));
        assert!(text.contains(
            "Physical outcome UNKNOWN\nExpiry not checked by auditor\nHOLD / do not retry"
        ));
        let counts = serde_json::to_value(summary)?;
        assert_eq!(counts["verified"], 3);
        assert_eq!(counts["duplicates"], 1);
        assert_eq!(counts["refused"], 2);
        assert_eq!(counts["refused_after_recording"], 1);
        assert_eq!(counts["refused_time_window"], 1);
        assert_eq!(counts["replay"], 1);

        for decision in [
            "SIMULATED LIGHT 1",
            "LIGHT 1 PICO ACK",
            "HELD LED OUTCOME UNKNOWN",
            "REFUSED EXPIRED AFTER RECORDING",
        ] {
            let other = report(4, decision)?;
            assert_eq!(inspect(&[&expired, &other])?.finding(), "CONFLICT");
            assert_eq!(inspect(&[&other, &expired])?.finding(), "CONFLICT");
        }
        let storage = report(5, "HELD CHECK STORAGE OR PINS")?;
        assert_eq!(inspect(&[&expired, &storage])?.finding(), "HELD");
        let observed = report(6, "LIGHT 1 LED WRITE COMPLETED")?;
        assert_eq!(run(dir, &request, &[&expired, &observed], true)?, 4);
        fs::write(&request, b"substituted bytes")?;
        assert!(inspect(&[&expired]).is_err());
        Ok(())
    }

    #[test]
    fn request_claims_are_bounded_and_untrusted() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("kit");
        provision(&root, "unit-a")?;
        let request = tmp.path().join("request");
        let inspect = |output: &str, target: &str| -> Result<Summary> {
            let raw = serde_json::json!({
                "package": {"data": {"action":"LIGHT 1"}, "signature":""},
                "authorization": {"data": {"output":output, "target":target, "id":"",
                    "issued":0, "expires":u64::MAX, "package_sha256":""}, "signature":""}
            });
            fs::write(&request, wire(&raw)?)?;
            collect(&root.join("auditor"), &request, &[])
        };
        let target = "a".repeat(32);
        for mode in ["approve", "approve-pi", "approve-pico"] {
            let s = inspect(mode, &target)?;
            let v = serde_json::to_value(&s)?;
            assert_eq!(v["claimed_output"], mode);
            assert_eq!(v["claimed_target"], target.as_str());
            assert_eq!(v["device"], "unit-a");
            assert_eq!(s.finding(), "MISSING");
            assert!(s.text().lines().all(|l| l.len() <= 32));
        }
        // Brackets cannot occur in a valid target, while UNKNOWN is a legal name.
        assert!(
            inspect("approve", "UNKNOWN")?
                .text()
                .contains("Claimed target\nUNKNOWN\n")
        );
        assert!(
            inspect("approve", "")?
                .text()
                .contains("Claimed target\n[unknown]\n")
        );
        for bad in [
            "unit-a\nRETRY",
            "\x1b[31m",
            &"a".repeat(33),
            "untrusted_label",
        ] {
            let s = inspect(bad, bad)?;
            let v = serde_json::to_value(&s)?;
            assert!(v["claimed_output"].is_null() && v["claimed_target"].is_null());
            assert!(!s.text().contains(bad));
        }
        let s = inspect("approve-other", "unit-a")?;
        let v = serde_json::to_value(&s)?;
        assert!(v["claimed_output"].is_null());
        assert_eq!(v["claimed_target"], "unit-a");
        Ok(())
    }
}
