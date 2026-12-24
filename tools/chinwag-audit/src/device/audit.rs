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
        || !canonical_id(&grant.id)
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

fn verdict(result: Result<(Summary, PinHashes)>) -> (Finding, Value) {
    // An invalid set yields no partial findings or caller-supplied fields.
    let mut out = json!({
        "provenance_verified": false, "device_finding": "INVALID",
        "freshness_asserted": false, "current_permission_asserted": false,
        "physical_outcome": "UNKNOWN", "retry_allowed": false
    });
    let Ok((summary, pins)) = result else {
        return (Finding::Invalid, out);
    };
    let finding = summary.classify();
    out["device_finding"] = json!(finding.as_str());
    out["provenance_verified"] = json!(true);
    out["reports"] = json!(summary);
    out["next_step"] = json!(summary.next_step());
    if finding.exit_code() != 0 {
        return (finding, out);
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
    (finding, out)
}

pub(crate) fn evaluate(args: &[&str]) -> (Finding, Value) {
    verdict(verify(args))
}
