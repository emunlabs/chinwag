//! Opt-in field exercise. All effects are simulated. The caller must suspend
//! the queue with v2-disconnect and issue a fresh challenge on reconnect.
//! Trust the clock, owner-only directories and durable, non-rollback storage.
use super::*;
use chinwag_audit::authority::{Bundle, Challenge, Policy, Receipt};
use serde::{Deserialize, de::DeserializeOwned};
use std::fs::File;

mod transition;
use transition::{
    CHALLENGE_DOMAIN, MAX_POLICY_LIFETIME_SECS, POLICY_DOMAIN, active, check_anchor, validate_next,
};

fn parse<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let v: T = serde_json::from_slice(bytes)?;
    if wire(&v)? != bytes {
        return Err("noncanonical encoding".into());
    }
    Ok(v)
}

fn public(sk: &SigningKey<MlDsa65>) -> Result<Vec<u8>> {
    Ok(sk
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| "public key")?
        .as_bytes()
        .to_vec())
}

struct Pins {
    target: String,
    builder: Vec<u8>,
    original: Vec<u8>,
    successor: Vec<u8>,
    device: Vec<u8>,
    authority: Vec<u8>,
}

impl Pins {
    fn load(dir: &Path) -> Result<Self> {
        let target = String::from_utf8(read(&dir.join("target"))?)?;
        name(&target)?;
        let mut keys = Vec::new();
        for role in ["builder", "approver", "successor", "device", "authority"] {
            let der = read(&dir.join(format!("{role}.pub")))?;
            let vk = VerifyingKey::<MlDsa65>::from_public_key_der(&der).map_err(|_| "bad pin")?;
            if vk
                .to_public_key_der()
                .map_err(|_| "bad pin encoding")?
                .as_bytes()
                != der
                || keys.contains(&der)
            {
                return Err("noncanonical or duplicate role pin".into());
            }
            keys.push(der);
        }
        let [builder, original, successor, device, authority] =
            keys.try_into().map_err(|_| "pin count")?;
        Ok(Self {
            target,
            builder,
            original,
            successor,
            device,
            authority,
        })
    }

    fn binding(&self) -> Result<Vec<u8>> {
        Ok(Sha256::digest(wire(&(
            "chinwag.rotation.v1",
            &self.target,
            hash(&self.builder),
            hash(&self.original),
            hash(&self.successor),
            hash(&self.device),
            hash(&self.authority),
        ))?)
        .to_vec())
    }
}

fn mkdir(p: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(p)?;
    Ok(())
}

fn prepare_v2(root: &Path, target: &str) -> Result<()> {
    prepare(root, target)?;
    let pins = root.join("pins");
    for role in ["authority", "successor"] {
        let dir = root.join(role);
        mkdir(&dir)?;
        let sk = SigningKey::<MlDsa65>::generate();
        ledger::new_file(&dir.join("secret.key"), sk.as_seed().as_slice())?;
        ledger::new_file(&pins.join(format!("{role}.pub")), &public(&sk)?)?;
    }
    ledger::new_file(
        &root.join("successor/builder.pub"),
        &read(&pins.join("builder.pub"))?,
    )?;
    File::open(pins)?.sync_all()?;
    Ok(())
}

// The test operator transports only public pins over an already authenticated
// channel. Never import a supplied device key into the receiver.
fn install_trust(dir: &Path, pins: &Path, device: &[u8]) -> Result<Vec<u8>> {
    let trust = dir.join("trust");
    mkdir(&trust)?;
    for file in [
        "builder.pub",
        "approver.pub",
        "successor.pub",
        "target",
        "authority.pub",
    ] {
        ledger::new_file(&trust.join(file), &read(&pins.join(file))?)?;
    }
    ledger::new_file(&trust.join("device.pub"), device)?;
    File::open(&trust)?.sync_all()?;
    Pins::load(&trust)?.binding()
}

fn enroll_v2(dir: &Path, pins: &Path, public_out: &Path) -> Result<()> {
    mkdir(dir)?;
    let sk = SigningKey::<MlDsa65>::generate();
    let device = public(&sk)?;
    let binding = install_trust(dir, pins, &device)?;
    mkdir(&dir.join("effects"))?;
    ledger::init_bound(dir, &binding)?;
    ledger::new_file(&dir.join("lock"), &binding)?;
    ledger::new_file(&dir.join("floor"), b"0")?;
    State::default().store(dir, 1)?;
    ledger::new_file(public_out, &device)?;
    ledger::new_file(&dir.join("secret.key"), sk.as_seed().as_slice())?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn pin_v2(root: &Path, device_pin: &Path) -> Result<()> {
    let device = read(device_pin)?;
    let pins = root.join("pins");
    for role in ["authority", "successor", "builder", "approver"] {
        if public(&key(&root.join(role))?)? != read(&pins.join(format!("{role}.pub")))? {
            return Err("local enrollment pins disagree".into());
        }
    }
    let binding = install_trust(root, &pins, &device)?;
    let authority = root.join("authority");
    for role in [&authority, &root.join("successor"), &root.join("approver")] {
        if install_trust(role, &root.join("trust"), &device)? != binding {
            return Err("inconsistent trust set".into());
        }
    }
    ledger::new_file(&authority.join("lock"), &binding)?;
    ledger::new_file(&authority.join("epoch"), b"1")?;
    File::open(authority)?.sync_all()?;
    Ok(())
}

fn provision_v2(root: &Path, target: &str) -> Result<()> {
    prepare_v2(root, target)?;
    let pin = root.join("auditor/device.pub");
    enroll_v2(&root.join("device"), &root.join("pins"), &pin)?;
    pin_v2(root, &pin)
}

fn lock(dir: &Path) -> Result<(File, Pins, SigningKey<MlDsa65>)> {
    let path = dir.join("lock");
    let lock = File::open(&path)?;
    lock.lock()?;
    let pins = Pins::load(&dir.join("trust"))?;
    if pins.binding()? != read(&path)? {
        return Err("trust set changed".into());
    }
    let sk = key(dir)?;
    Ok((lock, pins, sk))
}

fn issue(dir: &Path, pair: Option<(&Path, &Path)>) -> Result<()> {
    let (_lock, pins, sk) = lock(dir)?;
    if public(&sk)? != pins.authority {
        return Err("wrong authority".into());
    }
    let epoch = match read(&dir.join("epoch"))?.as_slice() {
        b"1" => 1,
        b"2" => 2,
        _ => return Err("authority state".into()),
    };
    let Some((input, out)) = pair else {
        if epoch != 1 {
            return Err("issuer already retired".into());
        }
        return ledger::snapshot(dir, b"2", "epoch");
    };
    let raw = read(input)?;
    let challenge: Signed<Challenge> = parse(&raw)?;
    if !check_bytes(&challenge, &pins.device)? {
        return Err("challenge signature".into());
    }
    let c = &challenge.data;
    let t = now()?;
    let policy = Policy {
        domain: POLICY_DOMAIN.into(),
        challenge_sha256: hash(&raw),
        target: pins.target.clone(),
        device_sha256: hash(&pins.device),
        epoch,
        issuer_sha256: active(epoch, &hash(&pins.original), &hash(&pins.successor))?,
        issued: t,
        expires: c
            .issued
            .checked_add(MAX_POLICY_LIFETIME_SECS)
            .ok_or("time overflow")?,
    };
    validate_next(
        c,
        &policy,
        t,
        c.floor,
        &pins.target,
        &hash(&pins.device),
        &hash(&raw),
        &hash(&pins.original),
        &hash(&pins.successor),
    )?;
    ledger::new_file(out, &wire(&sign(&sk, policy)?)?)
}

// Two slots keep the prior commit readable during a staged write. The small
// head selects exactly one slot. Never search for a replacement if it is lost.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    floor: u64,
    watermark: u64,
    challenge: Option<Signed<Challenge>>,
    installed: Option<Signed<Policy>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    slot: usize,
    digest: String,
}

const SLOTS: [&str; 2] = ["policy.0", "policy.1"];
impl State {
    fn load(dir: &Path) -> Result<(Self, usize)> {
        let h: Head = parse(&read(&dir.join("policy.head"))?)?;
        let slot = SLOTS.get(h.slot).ok_or("bad slot")?;
        let raw = read(&dir.join(slot))?;
        if hash(&raw) != h.digest {
            return Err("authority state damaged".into());
        }
        let state: Self = parse(&raw)?;
        if state.floor > 2 || (state.installed.is_some() && state.challenge.is_none()) {
            return Err("invalid authority state".into());
        }
        Ok((state, h.slot))
    }
    fn store(&self, dir: &Path, prior: usize) -> Result<()> {
        let slot = 1 - prior;
        let bytes = wire(self)?;
        ledger::snapshot(dir, &bytes, SLOTS[slot])?;
        #[cfg(test)]
        interrupt("staged");
        ledger::snapshot(
            dir,
            &wire(&Head {
                slot,
                digest: hash(&bytes),
            })?,
            "policy.head",
        )?;
        #[cfg(test)]
        interrupt("committed");
        Ok(())
    }
    fn tick(&mut self) -> Result<u64> {
        let t = now()?;
        if t < self.watermark {
            return Err("receiver clock regressed".into());
        }
        self.watermark = t;
        Ok(t)
    }
}

struct Receiver<'a> {
    dir: &'a Path,
    _lock: File,
    pins: Pins,
    sk: SigningKey<MlDsa65>,
    state: State,
    minimum: u64,
    slot: usize,
}
impl<'a> Receiver<'a> {
    fn open(dir: &'a Path) -> Result<Self> {
        let (_lock, pins, sk) = lock(dir)?;
        if public(&sk)? != pins.device {
            return Err("wrong receiver".into());
        }
        let (state, slot) = State::load(dir)?;
        let minimum = match read(&dir.join("floor"))?.as_slice() {
            b"0" => 0,
            b"1" => 1,
            b"2" => 2,
            _ => return Err("invalid floor".into()),
        };
        check_anchor(
            state.floor,
            minimum,
            state.installed.as_ref().map(|p| p.data.epoch),
            state.challenge.as_ref().map(|c| c.data.floor),
        )?;
        Ok(Self {
            dir,
            _lock,
            pins,
            sk,
            state,
            minimum,
            slot,
        })
    }
    fn disconnect(mut self) -> Result<()> {
        self.state.tick()?;
        self.state.floor = self.minimum;
        self.state.challenge = None;
        self.state.installed = None;
        self.state.store(self.dir, self.slot)
    }
    fn begin(mut self, out: &Path) -> Result<()> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "randomness unavailable")?;
        let issued = self.state.tick()?;
        self.state.floor = self.minimum;
        let c = sign(
            &self.sk,
            Challenge {
                domain: CHALLENGE_DOMAIN.into(),
                target: self.pins.target.clone(),
                device_sha256: hash(&self.pins.device),
                nonce: hex::encode(nonce),
                floor: self.state.floor,
                issued,
            },
        )?;
        let raw = wire(&c)?;
        self.state.challenge = Some(c);
        self.state.installed = None;
        self.state.store(self.dir, self.slot)?;
        ledger::new_file(out, &raw)
    }
    fn verify(&self, c: &Signed<Challenge>, p: &Signed<Policy>, t: u64, floor: u64) -> Result<()> {
        if !check_bytes(c, &self.pins.device)? || !check_bytes(p, &self.pins.authority)? {
            return Err("untrusted challenge or policy".into());
        }
        validate_next(
            &c.data,
            &p.data,
            t,
            floor,
            &self.pins.target,
            &hash(&self.pins.device),
            &hash(&wire(c)?),
            &hash(&self.pins.original),
            &hash(&self.pins.successor),
        )
    }
    fn sync(mut self, path: &Path) -> Result<()> {
        let t = self.state.tick()?;
        let c = self.state.challenge.as_ref().ok_or("begin required")?;
        let p: Signed<Policy> = parse(&read(path)?)?;
        // If signed responses straddle revocation, an older response must
        // never prevent the newer floor from taking effect. Equal epochs
        // require a new challenge. A delayed old response cannot undo it.
        if self.state.installed.is_some() {
            if p.data.epoch <= self.state.floor {
                return Err("policy already installed or superseded".into());
            }
            self.verify(c, &p, t, c.data.floor)?;
        } else {
            self.verify(c, &p, t, self.state.floor)?;
        }
        if p.data.epoch < self.minimum {
            return Err("below durable authority floor".into());
        }
        // The retirement barrier linearizes here under the receiver lock.
        // A crash after this point may leave the old slot selected. It can
        // never permit another delivery below the authenticated floor.
        if p.data.epoch > self.minimum {
            ledger::snapshot(self.dir, p.data.epoch.to_string().as_bytes(), "floor")?;
            #[cfg(test)]
            interrupt("barrier");
        }
        self.state.floor = p.data.epoch;
        self.state.installed = Some(p);
        self.state.store(self.dir, self.slot)
    }
    fn drain(mut self, path: &Path, out: &Path) -> Result<u8> {
        if self.state.floor != self.minimum {
            return Err("policy installation incomplete".into());
        }
        let raw = read(path)?;
        let request: Request = parse(&raw)?;
        let pins = &self.pins;
        let auth = &request.authorization;
        let grant = &auth.data;
        let original_scope = format!("approve-offline-v2-{}", hash(&pins.device));
        let original = check_bytes(auth, &pins.original)?;
        let successor = check_bytes(auth, &pins.successor)?;
        if original == successor
            || !check_bytes(&request.package, &pins.builder)?
            || grant.package_sha256 != hash(&wire(&request.package)?)
            || (original && grant.output != original_scope)
            || grant.target != pins.target
            || !ledger::canonical_id(&grant.id)
            || !matches!(request.package.data.action.as_str(), "LIGHT 1" | "LIGHT 2")
        {
            return Err("invalid request or role".into());
        }
        let t = self.state.tick()?;
        let c = self.state.challenge.as_ref().ok_or("challenge required")?;
        let p = self
            .state
            .installed
            .as_ref()
            .ok_or("synchronize before delivery")?;
        self.verify(c, p, t, c.data.floor)?;
        let successor_scope = format!("approve-v2-{}", hash(&wire(p)?));
        if self.state.floor != p.data.epoch
            || !valid_window(grant, t)
            || (successor
                && (p.data.epoch != 2
                    || grant.issued < p.data.issued
                    || grant.output != successor_scope))
        {
            return Err("inactive or expired grant".into());
        }
        // No output path reuse, even when multiple processes drain a single queue.
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(out)?;
        self.state.store(self.dir, self.slot)?;
        let identity = Identity {
            target: pins.target.clone(),
            builder: pins.builder.clone(),
            approver: if original {
                pins.original.clone()
            } else {
                pins.successor.clone()
            },
            binding: pins.binding()?,
        };
        let (code, decision) = if original && p.data.epoch == 2 {
            (2, "REFUSED REVOKED".to_string())
        } else {
            let checked_now = || -> Result<u64> {
                let current = now()?;
                if current < t || current >= p.data.expires {
                    return Err("policy time".into());
                }
                Ok(current)
            };
            let (code, decision) = decide(
                self.dir,
                &identity,
                &raw,
                if successor {
                    Output::BoundSim(&successor_scope)
                } else {
                    Output::BoundSim(&original_scope)
                },
                checked_now,
                #[cfg(test)]
                |_| Ok(()),
            )?;
            match code {
                0 => {
                    #[cfg(test)]
                    interrupt("claimed");
                    // The marker is a separate test observer, never an input to admission.
                    ledger::new_file(&self.dir.join("effects").join(&grant.id), b"simulation")?;
                    File::open(self.dir.join("effects"))?.sync_all()?;
                    #[cfg(test)]
                    interrupt("marked");
                    (code, decision)
                }
                3 => (code, decision),
                _ => return Err("request held; inspect journal before reconciliation".into()),
            }
        };
        let receipt = sign(
            &self.sk,
            Receipt {
                domain: "chinwag.receipt.v1".into(),
                policy_sha256: hash(&wire(p)?),
                request_sha256: hash(&raw),
                recorded: t,
                decision: decision.clone(),
            },
        )?;
        let bundle = Bundle {
            challenge: self.state.challenge.take().ok_or("challenge")?,
            policy: self.state.installed.take().ok_or("policy")?,
            request,
            receipt,
        };
        f.write_all(&wire(&bundle)?)?;
        f.sync_all()?;
        println!("{decision}");
        Ok(code)
    }
}

fn queue_original(dir: &Path, target: &str, package: &Path, out: &Path) -> Result<()> {
    let pins = Pins::load(&dir.join("trust"))?;
    if target != pins.target
        || public(&key(dir)?)? != pins.original
        || read(&dir.join("builder.pub"))? != pins.builder
    {
        return Err("offline approver identity mismatch".into());
    }
    approve(
        &format!("approve-offline-v2-{}", hash(&pins.device)),
        dir,
        target,
        package,
        out,
    )
}

fn approve_successor(
    dir: &Path,
    target: &str,
    package: &Path,
    policy: &Path,
    out: &Path,
) -> Result<()> {
    let pins = Pins::load(&dir.join("trust"))?;
    let bytes = read(policy)?;
    let signed: Signed<Policy> = parse(&bytes)?;
    let p = &signed.data;
    let t = now()?;
    if !check_bytes(&signed, &pins.authority)?
        || p.domain != POLICY_DOMAIN
        || p.device_sha256 != hash(&pins.device)
        || p.target != pins.target
        || target != p.target
        || p.epoch != 2
        || p.issuer_sha256 != hash(&pins.successor)
        || public(&key(dir)?)? != pins.successor
        || read(&dir.join("builder.pub"))? != pins.builder
        || !(p.issued..p.expires).contains(&t)
        || p.expires.saturating_sub(p.issued) > MAX_POLICY_LIFETIME_SECS
    {
        return Err("current signed successor policy required".into());
    }
    approve(
        &format!("approve-v2-{}", hash(&bytes)),
        dir,
        target,
        package,
        out,
    )
}

pub(super) fn run(args: &[&str]) -> Result<u8> {
    match args {
        ["v2-prepare", root, target] => prepare_v2(Path::new(root), target)?,
        ["v2-enroll", device, pins, out] => {
            enroll_v2(Path::new(device), Path::new(pins), Path::new(out))?
        }
        ["v2-pin", root, pin] => pin_v2(Path::new(root), Path::new(pin))?,
        ["v2-provision", root, target] => provision_v2(Path::new(root), target)?,
        ["v2-disconnect", dir] => Receiver::open(Path::new(dir))?.disconnect()?,
        ["v2-queue", dir, target, package, out] => {
            queue_original(Path::new(dir), target, Path::new(package), Path::new(out))?
        }
        ["v2-approve", dir, target, package, policy, out] => approve_successor(
            Path::new(dir),
            target,
            Path::new(package),
            Path::new(policy),
            Path::new(out),
        )?,
        ["v2-begin", dir, out] => Receiver::open(Path::new(dir))?.begin(Path::new(out))?,
        ["v2-issue", dir, input, out] => {
            issue(Path::new(dir), Some((Path::new(input), Path::new(out))))?
        }
        ["v2-revoke", dir] => issue(Path::new(dir), None)?,
        ["v2-sync", dir, policy] => Receiver::open(Path::new(dir))?.sync(Path::new(policy))?,
        ["v2-drain", dir, input, out] => {
            return Receiver::open(Path::new(dir))?.drain(Path::new(input), Path::new(out));
        }
        _ => return Err("invalid simulated authority command".into()),
    }
    Ok(0)
}

#[cfg(test)]
fn interrupt(stage: &str) {
    if env::var("CHINWAG_TEST_SYNC_EXIT").as_deref() == Ok(stage) {
        std::process::exit(79);
    }
}

#[cfg(test)]
mod tests;
