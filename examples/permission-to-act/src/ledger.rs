//! Small, deliberately bounded lab ledger. The trusted parent directory, lock,
//! identity and head must survive independently of received/. No automatic repair.
use super::*;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;

pub fn new_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

pub fn snapshot(dir: &Path, contents: &[u8], name: &str) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(contents)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(name))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn digest(root: &Path, binding: &[u8]) -> Result<Vec<u8>> {
    let state = root.join("received");
    if !state.symlink_metadata()?.is_dir() {
        return Err("missing journal".into());
    }
    let mut entries = Vec::new();
    for f in fs::read_dir(state)? {
        let f = f?;
        let name = f.file_name().into_string().map_err(|_| "journal name")?;
        if !f.file_type()?.is_file()
            || f.metadata()?.len() != 0
            || !canonical_id(&name)
            || entries.len() >= 4096
        {
            return Err("unexpected journal entry".into());
        }
        entries.push(name);
    }
    entries.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(fs::read(root.join("instance"))?);
    hash.update(binding);
    for e in entries {
        hash.update(e.as_bytes())
    }
    Ok(hash.finalize().to_vec())
}

pub fn canonical_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn init(root: &Path) -> Result<()> {
    init_bound(root, &[])
}
pub fn init_bound(root: &Path, binding: &[u8]) -> Result<()> {
    // Only called on explicit provisioning. Never invoked on receipt.
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(|_| "randomness unavailable")?;
    new_file(&root.join("instance"), &random)?;
    fs::create_dir(root.join("received"))?;
    new_file(&root.join("head"), &digest(root, binding)?)?;
    File::open(root)?.sync_all()?;
    Ok(())
}

pub fn claim(root: &Path, id: &str) -> Result<bool> {
    Ok(matches!(
        claim_checked(root, id, &[], || Ok(true))?,
        Claim::Fresh
    ))
}
pub enum Claim {
    Fresh,
    Duplicate,
    Expired,
}
pub fn claim_checked(
    root: &Path,
    id: &str,
    binding: &[u8],
    still_valid: impl FnOnce() -> Result<bool>,
) -> Result<Claim> {
    if !canonical_id(id) {
        return Err("invalid ID".into());
    }
    let identity = root.join("instance");
    let meta = identity.symlink_metadata()?;
    if !meta.is_file() || meta.len() != 32 || !root.join("head").symlink_metadata()?.is_file() {
        return Err("invalid trust state".into());
    }
    let lock = File::open(identity)?;
    lock.lock()?;
    if digest(root, binding)? != fs::read(root.join("head"))? {
        return Err("journal mismatch".into());
    }
    let state = root.join("received");
    if state.join(id).try_exists()? {
        return Ok(Claim::Duplicate);
    }
    if fs::read_dir(&state)?.count() >= 4096 {
        return Err("journal full".into());
    }
    if !still_valid()? {
        return Ok(Claim::Expired);
    }
    new_file(&state.join(id), &[])?;
    File::open(state)?.sync_all()?;
    snapshot(root, &digest(root, binding)?, "head")?;
    Ok(Claim::Fresh)
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "00000000000000000000000000000001";
    const B: &str = "00000000000000000000000000000002";
    #[test]
    fn validity_is_rechecked_inside_the_claim_lock() -> Result<()> {
        let d = tempfile::tempdir()?;
        init(d.path())?;
        let result = claim_checked(d.path(), A, &[], || {
            // A second descriptor cannot acquire the exclusive lock during validation.
            let other = File::open(d.path().join("instance"))?;
            assert!(other.try_lock().is_err());
            Ok(false)
        })?;
        assert!(matches!(result, Claim::Expired));
        assert!(!d.path().join("received").join(A).exists());
        Ok(())
    }
    #[test]
    fn restore_empty_or_stale_journal_is_held() -> Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path();
        init(p)?;
        assert!(claim(p, A)?);
        assert!(claim(p, B)?);
        fs::remove_file(p.join("received").join(B))?;
        assert!(claim(p, B).is_err());
        fs::remove_file(p.join("received").join(A))?;
        assert!(claim(p, A).is_err());
        assert!(claim(p, B).is_err());
        assert!(init(p).is_err());
        Ok(())
    }
    #[test]
    fn unexpected_files_and_missing_head_hold() -> Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path();
        init(p)?;
        new_file(&p.join("received").join(A), &[])?;
        assert!(claim(p, B).is_err());
        fs::remove_file(p.join("received").join(A))?;
        fs::remove_file(p.join("head"))?;
        assert!(claim(p, A).is_err());
        Ok(())
    }
}
