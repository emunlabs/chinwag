//! Field wire types, parsing limits and signature verification.
//! A parsed request alone is untrusted. Use the full audit for evidence.
use crate::Result;
use ml_dsa::{MlDsa65, Signature, Verifier, VerifyingKey, pkcs8::DecodePublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signed<T> {
    pub data: T,
    pub signature: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub action: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    pub output: String,
    pub target: String,
    pub id: String,
    pub issued: u64,
    pub expires: u64,
    pub package_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub package: Signed<Package>,
    pub authorization: Signed<Authorization>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub device: String,
    pub request_sha256: String,
    pub recorded: u64,
    pub decision: String,
}
pub fn hash(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
pub fn read(path: &Path) -> Result<Vec<u8>> {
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
pub fn wire<T: Serialize>(x: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(x)?)
}
pub fn check_bytes<T: Serialize>(signed: &Signed<T>, pin: &[u8]) -> Result<bool> {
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
pub fn name(s: &str) -> Result<()> {
    if !(1..=32).contains(&s.len()) || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
        return Err("invalid target".into());
    }
    Ok(())
}
pub fn valid_window(a: &Authorization, t: u64) -> bool {
    a.issued <= t && t < a.expires && a.expires.saturating_sub(a.issued) <= 600
}

pub fn canonical_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
