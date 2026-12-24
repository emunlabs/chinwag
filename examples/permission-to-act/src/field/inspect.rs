//! Read-only interpretation of a bounded set of device reports. Reported request
//! metadata is untrusted. Even a signed refusal may refer to malformed bytes.
use super::*;
use std::collections::BTreeSet;

const LIMIT: usize = 64;
#[derive(Default, Debug, Serialize)]
struct Summary {
    device: String,
    request_sha256: String,
    claimed_action: Option<&'static str>,
    claimed_expiry_unix: Option<u64>,
    verified: usize,
    duplicates: usize,
    replay: usize,
    refused: usize,
    held: usize,
    simulated: usize,
    host_observations: usize,
}

impl Summary {
    fn add(&mut self, decision: &str) -> Result<()> {
        match decision {
            "REPLAY" => self.replay += 1,
            "SIMULATED LIGHT 1" | "SIMULATED LIGHT 2" => self.simulated += 1,
            "LIGHT 1 PICO ACK" | "LIGHT 1 LED WRITE COMPLETED" => self.host_observations += 1,
            "HELD CHECK STORAGE OR PINS"
            | "HELD PICO OUTCOME UNKNOWN"
            | "HELD LED OUTCOME UNKNOWN" => self.held += 1,
            "REFUSED FORMAT"
            | "REFUSED ENCODING"
            | "REFUSED PACKAGE SIGNATURE"
            | "REFUSED AUTHORIZATION SIGNATURE"
            | "REFUSED PACKAGE DIGEST"
            | "REFUSED WRONG OUTPUT"
            | "REFUSED WRONG TARGET"
            | "REFUSED TIME WINDOW"
            | "REFUSED POLICY"
            | "REFUSED PI ONLY HAS LIGHT 1"
            | "REFUSED EXPIRED AFTER RECORDING" => self.refused += 1,
            _ => return Err("unsupported report decision".into()),
        }
        self.verified += 1;
        Ok(())
    }

    fn finding(&self) -> &'static str {
        // A second distinct positive report warrants review. Distinct bytes
        // alone cannot establish how many physical operations happened.
        if self.simulated + self.host_observations > 1 {
            "CONFLICT"
        } else if self.held > 0 {
            "HELD"
        } else if self.host_observations > 0 {
            "HOST_OBSERVATION"
        } else if self.simulated > 0 {
            "SIMULATED"
        } else if self.replay > 0 {
            "CONSUMED"
        } else if self.refused > 0 {
            "REFUSED"
        } else {
            "MISSING"
        }
    }
    // These suggestions explain a verdict. There is no path from prose to execution.
    fn next_step(&self) -> &'static str {
        match self.finding() {
            "CONFLICT" => "Preserve both reports",
            "HELD" => "Check journal and device",
            "MISSING" => "Locate the original report",
            "CONSUMED" => "Seek independent evidence",
            "REFUSED" => "Review this refusal only",
            "HOST_OBSERVATION" => "Check physical evidence",
            "SIMULATED" => "Keep the simulation report",
            _ => "Escalate for manual review",
        }
    }

    fn text(&self) -> String {
        let mut lines = vec![
            "FIELD / READ ONLY".to_string(),
            "Device".into(),
            self.device.clone(),
            format!(
                "Claimed action  {}",
                self.claimed_action.unwrap_or("UNKNOWN")
            ),
            "Claimed expiry (Unix seconds)".into(),
            self.claimed_expiry_unix
                .map_or_else(|| "UNKNOWN".into(), |t| t.to_string()),
            "Request SHA-256".into(),
        ];
        // Names are checked ASCII and bounded. Keep every digest character.
        for half in self.request_sha256.as_bytes().chunks(32) {
            lines.push(String::from_utf8_lossy(half).into_owned());
        }
        lines.extend([
            format!("Decision  {}", self.finding()),
            format!("Verified {}  Repeated {}", self.verified, self.duplicates),
            format!("Replay {}  Refused {}", self.replay, self.refused),
            format!("Held {}  Simulated {}", self.held, self.simulated),
            format!("Host observations {}", self.host_observations),
            "Physical outcome UNKNOWN".into(),
            "Expiry not checked by auditor".into(),
            "HOLD / do not retry".into(),
            self.next_step().into(),
        ]);
        lines.join("\n")
    }
}

pub(super) fn known_decision(decision: &str) -> Result<()> {
    Summary::default().add(decision)
}

fn collect(dir: &Path, request: &Path, reports: &[&str]) -> Result<Summary> {
    if reports.len() > LIMIT {
        return Err("too many reports".into());
    }
    let target = String::from_utf8(read(&dir.join("target"))?)?;
    name(&target)?;
    let pin = read(&dir.join("device.pub"))?;
    VerifyingKey::<MlDsa65>::from_public_key_der(&pin).map_err(|_| "invalid device pin")?;
    let raw = read(request)?;
    let parsed = serde_json::from_slice::<Request>(&raw).ok();
    // Never echo arbitrary request strings. Hash the exact bytes, even for a refusal.
    let mut s = Summary {
        device: target,
        request_sha256: hash(&raw),
        claimed_action: parsed
            .as_ref()
            .and_then(|r| match r.package.data.action.as_str() {
                "LIGHT 1" => Some("LIGHT 1"),
                "LIGHT 2" => Some("LIGHT 2"),
                _ => None,
            }),
        claimed_expiry_unix: parsed.map(|r| r.authorization.data.expires),
        ..Summary::default()
    };
    let mut seen = BTreeSet::new();
    for file in reports {
        let bytes = read(Path::new(file))?;
        if !seen.insert(hash(&bytes)) {
            s.duplicates += 1;
            continue;
        }
        let r: Signed<Report> = serde_json::from_slice(&bytes)?;
        if wire(&r)? != bytes
            || !check_bytes(&r, &pin)?
            || r.data.device != s.device
            || r.data.request_sha256 != s.request_sha256
        {
            return Err("invalid report binding".into());
        }
        s.add(&r.data.decision)?;
    }
    Ok(s)
}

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
    #[test]
    fn only_known_decisions_and_conservative_summary() {
        let mut s = Summary::default();
        assert!(s.add("REFUSED \x1b[31m").is_err());
        assert_eq!(s.verified, 0);
        for (event, expected) in [
            ("REFUSED TIME WINDOW", "REFUSED"),
            ("REPLAY", "CONSUMED"),
            ("LIGHT 1 PICO ACK", "HOST_OBSERVATION"),
            ("HELD CHECK STORAGE OR PINS", "HELD"),
            ("SIMULATED LIGHT 1", "CONFLICT"),
        ] {
            s.add(event).unwrap();
            assert_eq!(s.finding(), expected);
            assert!(s.text().lines().all(|l| l.len() <= 32));
        }
    }
}
