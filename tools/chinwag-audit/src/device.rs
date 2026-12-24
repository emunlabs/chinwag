//! Read-only interpretation of a bounded set of device reports. Reported request
//! metadata is untrusted. Even a signed refusal may refer to malformed bytes.
use crate::{Finding, Result, protocol::*};
use ml_dsa::{MlDsa65, VerifyingKey, pkcs8::DecodePublicKey};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;

pub(crate) mod audit;

pub(crate) const LIMIT: usize = 64;
#[derive(Default, Debug, Serialize)]
pub struct Summary {
    device: String,
    request_sha256: String,
    claimed_action: Option<&'static str>,
    claimed_output: Option<&'static str>,
    claimed_target: Option<String>,
    claimed_expiry_unix: Option<u64>,
    verified: usize,
    duplicates: usize,
    replay: usize,
    refused: usize,
    refused_time_window: usize,
    refused_after_recording: usize,
    held: usize,
    #[serde(skip)]
    held_after_claim: usize,
    #[serde(skip)]
    report_hashes: BTreeSet<String>,
    simulated: usize,
    host_observations: usize,
}

impl Summary {
    fn add(&mut self, decision: &str) -> Result<()> {
        match decision {
            "REPLAY" => self.replay += 1,
            "SIMULATED LIGHT 1" | "SIMULATED LIGHT 2" => self.simulated += 1,
            "LIGHT 1 PICO ACK" | "LIGHT 1 LED WRITE COMPLETED" => self.host_observations += 1,
            "HELD CHECK STORAGE OR PINS" => self.held += 1,
            "HELD PICO OUTCOME UNKNOWN" | "HELD LED OUTCOME UNKNOWN" => {
                self.held += 1;
                self.held_after_claim += 1;
            }
            "REFUSED TIME WINDOW" => {
                self.refused += 1;
                self.refused_time_window += 1;
            }
            "REFUSED EXPIRED AFTER RECORDING" => {
                self.refused += 1;
                self.refused_after_recording += 1;
            }
            "REFUSED FORMAT"
            | "REFUSED ENCODING"
            | "REFUSED PACKAGE SIGNATURE"
            | "REFUSED AUTHORIZATION SIGNATURE"
            | "REFUSED PACKAGE DIGEST"
            | "REFUSED WRONG OUTPUT"
            | "REFUSED WRONG TARGET"
            | "REFUSED POLICY"
            | "REFUSED PI ONLY HAS LIGHT 1" => self.refused += 1,
            _ => return Err("unsupported report decision".into()),
        }
        self.verified += 1;
        Ok(())
    }

    pub fn finding(&self) -> &'static str {
        self.classify().as_str()
    }
    fn classify(&self) -> Finding {
        // Only one delivery can make a fresh claim. A replay observes that
        // claim, and a storage hold may occur before the claim is known.
        if self.simulated
            + self.host_observations
            + self.held_after_claim
            + self.refused_after_recording
            > 1
        {
            Finding::Conflict
        } else if self.held > 0 {
            Finding::Held
        } else if self.host_observations > 0 {
            Finding::HostObservation
        } else if self.simulated > 0 {
            Finding::Simulated
        } else if self.replay > 0 || self.refused_after_recording > 0 {
            Finding::Consumed
        } else if self.refused > 0 {
            Finding::Refused
        } else {
            Finding::Missing
        }
    }
    // These suggestions explain a verdict. There is no path from prose to execution.
    pub fn next_step(&self) -> &'static str {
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

    pub fn text(&self) -> String {
        let mut lines = vec![
            "FIELD / READ ONLY".to_string(),
            "Device".into(),
            self.device.clone(),
            format!(
                "Claimed action  {}",
                self.claimed_action.unwrap_or("UNKNOWN")
            ),
            format!(
                "Claimed output  {}",
                self.claimed_output.unwrap_or("UNKNOWN")
            ),
            "Claimed target".into(),
            self.claimed_target.as_deref().unwrap_or("[unknown]").into(),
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
            format!("Refused time window {}", self.refused_time_window),
            format!("Refused after recording {}", self.refused_after_recording),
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

pub fn known_decision(decision: &str) -> Result<()> {
    Summary::default().add(decision)
}

pub fn collect(dir: &Path, request: &Path, reports: &[&str]) -> Result<Summary> {
    summarize(
        String::from_utf8(read(&dir.join("target"))?)?,
        read(&dir.join("device.pub"))?,
        read(request)?,
        reports,
        |_| true,
    )
}

// Both readers verify exactly the bytes they summarize. The historical audit
// also checks the request and its correspondence to output-specific reports.
fn summarize(
    target: String,
    pin: Vec<u8>,
    raw: Vec<u8>,
    reports: &[&str],
    consistent: impl Fn(&str) -> bool,
) -> Result<Summary> {
    if reports.len() > LIMIT {
        return Err("too many reports".into());
    }
    name(&target)?;
    VerifyingKey::<MlDsa65>::from_public_key_der(&pin).map_err(|_| "invalid device pin")?;
    // Never echo arbitrary request strings. Hash the exact bytes, even for a refusal.
    let mut s = Summary {
        device: target,
        request_sha256: hash(&raw),
        ..Summary::default()
    };
    if let Ok(r) = serde_json::from_slice::<Request>(&raw) {
        let a = r.authorization.data;
        s.claimed_action = match r.package.data.action.as_str() {
            "LIGHT 1" => Some("LIGHT 1"),
            "LIGHT 2" => Some("LIGHT 2"),
            _ => None,
        };
        s.claimed_output = match a.output.as_str() {
            "approve" => Some("approve"),
            "approve-pi" => Some("approve-pi"),
            "approve-pico" => Some("approve-pico"),
            _ => None,
        };
        s.claimed_target = name(&a.target).is_ok().then_some(a.target);
        s.claimed_expiry_unix = Some(a.expires);
    }
    for file in reports {
        let bytes = read(Path::new(file))?;
        if !s.report_hashes.insert(hash(&bytes)) {
            s.duplicates += 1;
            continue;
        }
        let r: Signed<Report> = serde_json::from_slice(&bytes)?;
        if wire(&r)? != bytes
            || !check_bytes(&r, &pin)?
            || r.data.device != s.device
            || r.data.request_sha256 != s.request_sha256
            || !consistent(&r.data.decision)
        {
            return Err("invalid report binding".into());
        }
        s.add(&r.data.decision)?;
    }
    Ok(s)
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
