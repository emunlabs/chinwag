use super::*;

mod tests {
    use super::*;

    fn valid_chain(dir: &Path, device: &SigningKey<MlDsa65>, raw: &[u8]) -> Result<bool> {
        fs::write(dir.join("device.pub"), public(device))?;
        fs::write(dir.join("target"), "unit-a")?;
        let req = dir.join("request");
        let rep = dir.join("report");
        fs::write(&req, raw)?;
        let r = sign(
            device,
            Report {
                device: "unit-a".into(),
                request_sha256: hash(raw),
                recorded: 101,
                decision: "REPLAY".into(),
            },
        )?;
        fs::write(&rep, wire(&r)?)?;
        Ok(chinwag_audit::audit(dir, &req, &[&rep]).exit_code() == 0)
    }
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
            assert_eq!(valid_chain(tmp.path(), device, &wire(&r)?)?, valid);
        }
        Ok(())
    }

    #[test]
    fn signed_parts_must_agree_and_use_the_canonical_encoding() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let b = SigningKey::<MlDsa65>::generate();
        let a = SigningKey::<MlDsa65>::generate();
        let d = SigningKey::<MlDsa65>::generate();
        let valid = |bytes: &[u8]| valid_chain(dir, &d, bytes).unwrap();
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
            let result = chinwag_audit::audit_args(&[
                dir.to_str().unwrap(),
                req.to_str().unwrap(),
                receipt.to_str().unwrap(),
            ]);
            let (status, out) = (result.exit_code(), result.json());
            assert_eq!(status, if want == "INVALID" { 4 } else { 0 });
            assert_eq!(out["device_finding"], want);
            assert_eq!(out["retry_allowed"], false);
        }
        Ok(())
    }
}
