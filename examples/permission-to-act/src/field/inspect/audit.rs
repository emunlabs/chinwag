//! Verify historical provenance against a separately trusted enrollment.
//! This reader has no clock, private keys, ledger, dispatch or output path.
use super::*;
use serde_json::{Value, json};

struct PinHashes {
    builder: String,
    approver: String,
    device: String,
}

fn verify_request(
    dir: &Path,
    target: &str,
    pin: &[u8],
    raw: &[u8],
) -> Result<(Request, PinHashes)> {
    let builder = read(&dir.join("builder.pub"))?;
    let approver = read(&dir.join("approver.pub"))?;
    let parse = |bytes: &[u8]| {
        VerifyingKey::<MlDsa65>::from_public_key_der(bytes).map_err(|_| "invalid role pin")
    };
    let (b, a, d) = (parse(&builder)?, parse(&approver)?, parse(pin)?);
    if b == a || b == d || a == d {
        return Err("expected three distinct roles".into());
    }
    let r: Request = serde_json::from_slice(raw)?;
    let grant = &r.authorization.data;
    if wire(&r)? != raw
        || !check_bytes(&r.package, &builder)?
        || !check_bytes(&r.authorization, &approver)?
        || grant.package_sha256 != hash(&wire(&r.package)?)
        || grant.target != target
        || !ledger::canonical_id(&grant.id)
        || !valid_window(grant, grant.issued)
        || !matches!(
            (grant.output.as_str(), r.package.data.action.as_str()),
            ("approve", "LIGHT 1" | "LIGHT 2") | ("approve-pi" | "approve-pico", "LIGHT 1")
        )
    {
        return Err("invalid historical request".into());
    }
    Ok((
        r,
        PinHashes {
            builder: hash(&builder),
            approver: hash(&approver),
            device: hash(pin),
        },
    ))
}

fn consistent(r: &Request, decision: &str) -> bool {
    let output = r.authorization.data.output.as_str();
    match decision {
        "LIGHT 1 PICO ACK" | "HELD PICO OUTCOME UNKNOWN" => output == "approve-pico",
        "LIGHT 1 LED WRITE COMPLETED" | "HELD LED OUTCOME UNKNOWN" => output == "approve-pi",
        other => match other.strip_prefix("SIMULATED ") {
            Some(action) => output == "approve" && r.package.data.action == action,
            // Refusals describe this delivery. A device can have different
            // trust settings. Summary::add still checks the decision vocabulary.
            None => true,
        },
    }
}

fn verify(args: &[&str]) -> Result<(Summary, PinHashes)> {
    let [dir, request, reports @ ..] = args else {
        return Err("missing arguments".into());
    };
    if dir.is_empty() {
        return Err("expected explicit trust directory".into());
    }
    if !(1..=LIMIT).contains(&reports.len()) {
        return Err("expected a bounded set of reports".into());
    }
    let dir = Path::new(dir);
    let target = String::from_utf8(read(&dir.join("target"))?)?;
    let pin = read(&dir.join("device.pub"))?;
    let raw = read(Path::new(request))?;
    let (r, pins) = verify_request(dir, &target, &pin, &raw)?;
    let summary = summarize(target, pin, raw, reports, |decision| {
        consistent(&r, decision)
    })?;
    Ok((summary, pins))
}

fn verdict(result: Result<(Summary, PinHashes)>) -> (u8, Value) {
    // An invalid set yields no partial findings or caller-supplied fields.
    let mut out = json!({
        "provenance_verified": false, "device_finding": "INVALID",
        "freshness_asserted": false, "current_permission_asserted": false,
        "physical_outcome": "UNKNOWN", "retry_allowed": false
    });
    let Ok((summary, pins)) = result else {
        return (4, out);
    };
    let finding = summary.finding();
    out["device_finding"] = json!(finding);
    out["provenance_verified"] = json!(true);
    out["reports"] = json!(summary);
    out["next_step"] = json!(summary.next_step());
    if matches!(finding, "HELD" | "CONFLICT" | "MISSING") {
        return (4, out);
    }
    // A handoff compares the exact set observed, regardless of delivery order.
    // Never include local paths, private material, or the reviewer's clock.
    out["evidence_inventory"] = json!({
        "schema":"chinwag.field-evidence.v1",
        "target":summary.device,
        "builder_sha256":pins.builder,
        "approver_sha256":pins.approver,
        "device_sha256":pins.device,
        "request_sha256":summary.request_sha256,
        "report_sha256":summary.report_hashes,
        "global_completeness_proved":false,
    });
    (0, out)
}

pub(in crate::field) fn run(args: &[&str]) -> u8 {
    let (code, output) = verdict(verify(args));
    println!("{output}");
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(key: &SigningKey<MlDsa65>) -> Vec<u8> {
        key.verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn fixture(
        dir: &Path,
        builder: &SigningKey<MlDsa65>,
        approver: &SigningKey<MlDsa65>,
    ) -> Result<Request> {
        fs::write(dir.join("builder.pub"), public(builder))?;
        fs::write(dir.join("approver.pub"), public(approver))?;
        let package = sign(
            builder,
            Package {
                action: "LIGHT 1".into(),
            },
        )?;
        let authorization = sign(
            approver,
            Authorization {
                output: "approve".into(),
                target: "unit-a".into(),
                id: "ab".repeat(16),
                issued: 100,
                expires: 700,
                package_sha256: hash(&wire(&package)?),
            },
        )?;
        Ok(Request {
            package,
            authorization,
        })
    }

    #[test]
    fn distinct_roles_even_when_every_signature_verifies() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let b = SigningKey::<MlDsa65>::generate();
        let a = SigningKey::<MlDsa65>::generate();
        let d = SigningKey::<MlDsa65>::generate();
        for (builder, approver, device, valid) in [
            (&b, &a, &d, true),
            (&b, &b, &d, false),
            (&b, &a, &b, false),
            (&b, &a, &a, false),
        ] {
            let r = fixture(tmp.path(), builder, approver)?;
            assert!(check_bytes(&r.package, &public(builder))?);
            assert!(check_bytes(&r.authorization, &public(approver))?);
            assert_eq!(
                verify_request(tmp.path(), "unit-a", &public(device), &wire(&r)?).is_ok(),
                valid
            );
        }
        Ok(())
    }

    #[test]
    fn signed_parts_must_agree_and_use_the_canonical_encoding() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let b = SigningKey::<MlDsa65>::generate();
        let a = SigningKey::<MlDsa65>::generate();
        let pin = public(&SigningKey::<MlDsa65>::generate());
        let valid = |bytes: &[u8]| verify_request(dir, "unit-a", &pin, bytes).is_ok();
        let mut r = fixture(dir, &b, &a)?;
        let raw = String::from_utf8(wire(&r)?)?;
        assert!(valid(raw.as_bytes()));
        for changed in [
            format!("{raw}\n"),
            raw.replacen('{', r#"{"extra":0,"#, 1),
            raw.replacen('{', r#"{"package":null,"#, 1),
            raw.replace("LIGHT 1", "LIGHT 2"),
        ] {
            assert!(!valid(changed.as_bytes()));
        }
        std::mem::swap(&mut r.package.signature, &mut r.authorization.signature);
        assert!(!valid(&wire(&r)?));
        r = fixture(dir, &b, &a)?;
        r.package = sign(
            &b,
            Package {
                action: "LIGHT 2".into(),
            },
        )?;
        assert!(check_bytes(&r.package, &public(&b))?);
        assert!(check_bytes(&r.authorization, &public(&a))?);
        assert!(!valid(&wire(&r)?));
        for expiry in [99, 100, 701, u64::MAX] {
            let mut r = fixture(dir, &b, &a)?;
            r.authorization.data.expires = expiry;
            r.authorization = sign(&a, r.authorization.data)?;
            assert!(!valid(&wire(&r)?));
        }
        Ok(())
    }

    #[test]
    fn late_refusal_is_evidence_but_wrong_device_or_output_is_invalid() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let d = SigningKey::<MlDsa65>::generate();
        let r = fixture(dir, &SigningKey::generate(), &SigningKey::generate())?;
        let raw = wire(&r)?;
        fs::write(dir.join("device.pub"), public(&d))?;
        fs::write(dir.join("target"), "unit-a")?;
        let req = dir.join("request");
        let receipt = dir.join("receipt");
        fs::write(&req, &raw)?;
        for (device, decision, want) in [
            ("unit-a", "REFUSED TIME WINDOW", "REFUSED"),
            ("unit-a", "REFUSED EXPIRED AFTER RECORDING", "CONSUMED"),
            ("unit-b", "REPLAY", "INVALID"),
            ("unit-a", "LIGHT 1 PICO ACK", "INVALID"),
            ("unit-a", "SIMULATED LIGHT 2", "INVALID"),
        ] {
            let signed = sign(
                &d,
                Report {
                    device: device.into(),
                    recorded: 801,
                    request_sha256: hash(&raw),
                    decision: decision.into(),
                },
            )?;
            fs::write(&receipt, wire(&signed)?)?;
            let (status, out) = verdict(verify(&[
                dir.to_str().unwrap(),
                req.to_str().unwrap(),
                receipt.to_str().unwrap(),
            ]));
            assert_eq!(status, if want == "INVALID" { 4 } else { 0 });
            assert_eq!(out["device_finding"], want);
            assert_eq!(out["retry_allowed"], false);
        }
        Ok(())
    }
}
