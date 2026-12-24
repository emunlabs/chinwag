//! Offline teaching fixture. No network or production credentials.
use super::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed<T> {
    data: T,
    signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    action: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorization {
    output: String,
    target: String,
    id: String,
    issued: u64,
    expires: u64,
    package_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    package: Signed<Package>,
    authorization: Signed<Authorization>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    device: String,
    request_sha256: String,
    recorded: u64,
    decision: String,
}
fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn hash(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
fn read(path: &Path) -> Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags, open};
    // Trust the parent directory. Check the opened leaf, with no symlink
    // traversal or blocking FIFO open between metadata and the bounded read.
    if !path.symlink_metadata()?.is_file() {
        return Err("expected regular input".into());
    }
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let file = fs::File::from(open(path, flags, Mode::empty())?);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > 65536 {
        return Err("expected small regular input".into());
    }
    use std::io::Read;
    let mut out = Vec::new();
    file.take(65537).read_to_end(&mut out)?;
    if out.len() > 65536 {
        return Err("input grew beyond limit".into());
    }
    Ok(out)
}
fn wire<T: Serialize>(x: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(x)?)
}
fn key(dir: &Path) -> Result<SigningKey<MlDsa65>> {
    let raw = Zeroizing::new(read(&dir.join("secret.key"))?);
    Ok(SigningKey::from_seed(
        raw.as_slice().try_into().map_err(|_| "seed length")?,
    ))
}
fn sign<T: Serialize>(key: &SigningKey<MlDsa65>, data: T) -> Result<Signed<T>> {
    let sig: Signature<MlDsa65> = key.try_sign(&wire(&data)?).map_err(|_| "signing failed")?;
    Ok(Signed {
        data,
        signature: hex::encode(sig.encode()),
    })
}
fn check<T: Serialize>(signed: &Signed<T>, pin: &Path) -> Result<bool> {
    check_bytes(signed, &read(pin)?)
}
fn check_bytes<T: Serialize>(signed: &Signed<T>, pin: &[u8]) -> Result<bool> {
    let pk = VerifyingKey::<MlDsa65>::from_public_key_der(pin).map_err(|_| "invalid pin")?;
    // A report has one wire spelling. Alternate hex case must not make a
    // second distinct observation out of a copy of a genuine receipt.
    if signed.signature.bytes().any(|ch| ch.is_ascii_uppercase()) {
        return Ok(false);
    }
    let Ok(raw) = hex::decode(&signed.signature) else {
        return Ok(false);
    };
    let Ok(sig) = Signature::<MlDsa65>::try_from(raw.as_slice()) else {
        return Ok(false);
    };
    Ok(pk.verify(&wire(&signed.data)?, &sig).is_ok())
}
fn name(s: &str) -> Result<()> {
    if !(1..=32).contains(&s.len()) || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        return Err("invalid target".into());
    }
    Ok(())
}
// Hash the same identity and keys used for this decision, without rereading them.
struct Identity {
    target: String,
    builder: Vec<u8>,
    approver: Vec<u8>,
    binding: Vec<u8>,
}
fn identity(dir: &Path, key: &SigningKey<MlDsa65>) -> Result<Identity> {
    let target = String::from_utf8(read(&dir.join("target"))?)?;
    name(&target)?;
    let builder = read(&dir.join("builder.pub"))?;
    let approver = read(&dir.join("approver.pub"))?;
    let device = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| "device key")?;
    let binding = Sha256::digest(wire(&(
        &target,
        hash(&builder),
        hash(&approver),
        hash(device.as_bytes()),
    ))?)
    .to_vec();
    Ok(Identity {
        target,
        builder,
        approver,
        binding,
    })
}
fn prepare(root: &Path, target: &str) -> Result<()> {
    name(target)?;
    let mkdir = |path: &Path| fs::DirBuilder::new().mode(0o700).create(path);
    mkdir(root)?;
    for role in ["builder", "approver", "pins", "auditor"] {
        mkdir(&root.join(role))?;
    }
    for role in ["builder", "approver"] {
        let sk = SigningKey::<MlDsa65>::generate();
        ledger::new_file(&root.join(role).join("secret.key"), sk.as_seed().as_slice())?;
        let der = sk
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| "public key")?;
        ledger::new_file(
            &root.join("pins").join(format!("{role}.pub")),
            der.as_bytes(),
        )?;
        if role == "builder" {
            ledger::new_file(&root.join("approver/builder.pub"), der.as_bytes())?;
        }
    }
    for role in ["pins", "auditor"] {
        ledger::new_file(&root.join(role).join("target"), target.as_bytes())?;
    }
    Ok(())
}

// Supply the pins over a previously authenticated channel. Never import a secret.
fn enroll(dir: &Path, pins: &Path, public: &Path) -> Result<()> {
    let target = String::from_utf8(read(&pins.join("target"))?)?;
    name(&target)?;
    let builder = read(&pins.join("builder.pub"))?;
    let approver = read(&pins.join("approver.pub"))?;
    let parse = |bytes: &[u8]| {
        VerifyingKey::<MlDsa65>::from_public_key_der(bytes).map_err(|_| "invalid role pin")
    };
    if parse(&builder)? == parse(&approver)? {
        return Err("expected separate role pins".into());
    }
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    ledger::new_file(&dir.join("target"), target.as_bytes())?;
    ledger::new_file(&dir.join("builder.pub"), &builder)?;
    ledger::new_file(&dir.join("approver.pub"), &approver)?;
    let key = SigningKey::<MlDsa65>::generate();
    let der = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| "device key")?;
    // Publishing may fail if an auditor pin already exists. Leave no private
    // signing key or usable journal in that case. Never reuse a partial kit.
    ledger::new_file(public, der.as_bytes())?;
    ledger::new_file(&dir.join("secret.key"), key.as_seed().as_slice())?;
    ledger::init_bound(dir, &identity(dir, &key)?.binding)?;
    Ok(())
}

fn provision(root: &Path, target: &str) -> Result<()> {
    prepare(root, target)?;
    enroll(
        &root.join("device"),
        &root.join("pins"),
        &root.join("auditor/device.pub"),
    )?;
    println!("Test roles created for {target}. Keep the three secret keys private.");
    Ok(())
}
fn approve(output: &str, dir: &Path, target: &str, package: &Path, out: &Path) -> Result<()> {
    name(target)?;
    let package: Signed<Package> = serde_json::from_slice(&read(package)?)?;
    if !check(&package, &dir.join("builder.pub"))?
        || !matches!(package.data.action.as_str(), "LIGHT 1" | "LIGHT 2")
    {
        return Err("invalid package".into());
    }
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| "randomness unavailable")?;
    let issued = now()?;
    let authorization = sign(
        &key(dir)?,
        Authorization {
            output: output.to_owned(),
            target: target.into(),
            id: hex::encode(nonce),
            issued,
            expires: issued + 600,
            package_sha256: hash(&wire(&package)?),
        },
    )?;
    let request = Request {
        package,
        authorization,
    };
    ledger::new_file(out, &wire(&request)?)?;
    println!(
        "Test {output} for {} on {target} · 10 minutes",
        request.package.data.action
    );
    Ok(())
}

fn valid_window(a: &Authorization, t: u64) -> bool {
    a.issued <= t && t < a.expires && a.expires.saturating_sub(a.issued) <= 600
}

#[derive(Clone, Copy)]
enum Output<'a> {
    Sim,
    Pi,
    Pico(&'a str),
}
fn decide(
    dir: &Path,
    identity: &Identity,
    b: &[u8],
    sink: Output<'_>,
    mut clock: impl FnMut() -> Result<u64>,
    #[cfg(test)] observe_simulation: impl FnOnce(&Path) -> Result<()>,
) -> Result<(u8, String)> {
    let refuse = |s: &str| Ok((2, format!("REFUSED {s}")));
    let Ok(r) = serde_json::from_slice::<Request>(b) else {
        return refuse("FORMAT");
    };
    if wire(&r)? != b {
        return refuse("ENCODING");
    }
    if !check_bytes(&r.package, &identity.builder)? {
        return refuse("PACKAGE SIGNATURE");
    }
    if !check_bytes(&r.authorization, &identity.approver)? {
        return refuse("AUTHORIZATION SIGNATURE");
    }
    let a = &r.authorization.data;
    if a.package_sha256 != hash(&wire(&r.package)?) {
        return refuse("PACKAGE DIGEST");
    }
    let permitted = match sink {
        Output::Sim => "approve",
        Output::Pi => "approve-pi",
        Output::Pico(_) => "approve-pico",
    };
    if a.output != permitted {
        return refuse("WRONG OUTPUT");
    }
    if a.target != identity.target {
        return refuse("WRONG TARGET");
    }
    if !valid_window(a, clock()?) {
        return refuse("TIME WINDOW");
    }
    let action = &r.package.data.action;
    if !ledger::canonical_id(&a.id) || !matches!(action.as_str(), "LIGHT 1" | "LIGHT 2") {
        return refuse("POLICY");
    }
    if !matches!(sink, Output::Sim) && action != "LIGHT 1" {
        return refuse("PI ONLY HAS LIGHT 1");
    }
    match ledger::claim_checked(dir, &a.id, &identity.binding, || {
        Ok(valid_window(a, clock()?))
    })? {
        ledger::Claim::Duplicate => return Ok((3, "REPLAY".into())),
        ledger::Claim::Expired => return refuse("TIME WINDOW"),
        ledger::Claim::Fresh => {}
    }
    if !valid_window(a, clock()?) {
        return refuse("EXPIRED AFTER RECORDING");
    }
    if let Output::Pico(port) = sink {
        return Ok(match crate::pico::pulse(port) {
            Ok(()) => (0, "LIGHT 1 PICO ACK".into()),
            Err(_) => (4, "HELD PICO OUTCOME UNKNOWN".into()),
        });
    }
    if matches!(sink, Output::Pi) {
        return Ok(match crate::pi::pulse() {
            Ok(()) => (0, "LIGHT 1 LED WRITE COMPLETED".into()),
            Err(_) => (4, "HELD LED OUTCOME UNKNOWN".into()),
        });
    }
    #[cfg(test)]
    observe_simulation(dir)?;
    Ok((0, format!("SIMULATED {action}")))
}

fn apply(dir: &Path, input: &Path, output: &Path, sink: Output<'_>) -> Result<u8> {
    let key = key(dir)?;
    let identity = identity(dir, &key)?;
    let raw = read(input)?;
    // Reserve the output before recording the ID or issuing a local action.
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)?;
    let (code, decision) = decide(
        dir,
        &identity,
        &raw,
        sink,
        now,
        #[cfg(test)]
        interruption::observe_simulation,
    )
    .unwrap_or((4, "HELD CHECK STORAGE OR PINS".into()));
    let signed = sign(
        &key,
        Report {
            device: identity.target,
            request_sha256: hash(&raw),
            recorded: now()?,
            decision,
        },
    )?;
    f.write_all(&wire(&signed)?)?;
    f.sync_all()?;
    println!("{}", signed.data.decision);
    Ok(code)
}

mod inspect;

pub fn invalid_audit() -> u8 {
    inspect::audit::run(&[])
}

pub const COMMANDS: &str = "provision, prepare, enroll, pack, approve, approve-pi, approve-pico, apply, apply-pi, apply-pico, verify, inspect, inspect-json, audit-json";

pub fn run(args: &[String]) -> Result<u8> {
    let v: Vec<_> = args.iter().map(String::as_str).collect();
    match v.as_slice() {
        ["provision", dir, target] => provision(Path::new(dir), target)?,
        ["prepare", dir, target] => prepare(Path::new(dir), target)?,
        ["enroll", dir, pins, public] => {
            enroll(Path::new(dir), Path::new(pins), Path::new(public))?
        }
        ["pack", dir, l @ ("1" | "2"), out] => {
            let package = sign(
                &key(Path::new(dir))?,
                Package {
                    action: format!("LIGHT {l}"),
                },
            )?;
            ledger::new_file(Path::new(out), &wire(&package)?)?;
        }
        [
            mode @ ("approve" | "approve-pi" | "approve-pico"),
            dir,
            target,
            package,
            out,
        ] => approve(
            mode,
            Path::new(dir),
            target,
            Path::new(package),
            Path::new(out),
        )?,
        [mode @ ("apply" | "apply-pi"), dir, input, out] => {
            return apply(
                Path::new(dir),
                Path::new(input),
                Path::new(out),
                if *mode == "apply-pi" {
                    Output::Pi
                } else {
                    Output::Sim
                },
            );
        }
        ["apply-pico", dir, input, out, port] if crate::pico::allowed(port) => {
            return apply(
                Path::new(dir),
                Path::new(input),
                Path::new(out),
                Output::Pico(port),
            );
        }
        [
            mode @ ("inspect" | "inspect-json"),
            dir,
            input,
            receipts @ ..,
        ] => {
            return inspect::run(
                Path::new(dir),
                Path::new(input),
                receipts,
                *mode == "inspect-json",
            );
        }
        ["audit-json", args @ ..] => return Ok(inspect::audit::run(args)),
        ["verify", dir, input, receipt] => {
            let dir = Path::new(dir);
            let raw = read(Path::new(receipt))?;
            let r: Signed<Report> = serde_json::from_slice(&raw)?;
            if wire(&r)? != raw
                || !check(&r, &dir.join("device.pub"))?
                || r.data.request_sha256 != hash(&read(Path::new(input))?)
                || r.data.device.as_bytes() != read(&dir.join("target"))?
            {
                return Err("receipt verification failed".into());
            }
            name(&r.data.device)?;
            inspect::known_decision(&r.data.decision)?;
            println!(
                "VERIFIED {} · {} · SHA256 {}",
                r.data.device,
                r.data.decision,
                hash(&raw)
            );
        }
        _ => {
            return Err(
                format!("expected a field command with paths as documented ({COMMANDS})").into(),
            );
        }
    }
    Ok(0)
}
#[cfg(test)]
mod expiry;
#[cfg(test)]
mod interruption;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authorization_window_is_bounded() {
        let mut a = Authorization {
            output: "approve".into(),
            issued: 100,
            expires: 700,
            target: String::new(),
            id: String::new(),
            package_sha256: String::new(),
        };
        assert!(!valid_window(&a, 99));
        assert!(valid_window(&a, 100));
        assert!(!valid_window(&a, 700));
        a.expires = 701;
        assert!(!valid_window(&a, 400));
        a.expires = 10;
        assert!(!valid_window(&a, 100));
    }
}
