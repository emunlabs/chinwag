// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Offline `SLH-DSA-SHA2-192s` Root Ceremony & Zero-Rebuild Roster Tool (`CHWG-PQC-01`).
//!
//! Binds a `48 B` `SLH-DSA-SHA2-192s` `RootTrustPinFile` and `<= 2 MiB` `OfflineRosterBundleV2`
//! directly to an exact release binary SHA-256 without recompiling any binary.
//! Enforces atomic `O_CREAT | O_EXCL | O_NOFOLLOW` `0600` private-key custody (`sync_all()`),
//! zeroized root-key reads (`0600`, `nlink == 1`, owner UID, `O_NOFOLLOW`), non-downgrading
//! epoch floors, and universal live-signing-directory refusal unless `--allow-live-cutover` is
//! explicitly passed.

#![forbid(unsafe_code)]

use chinwag_pqc::{
    encode_b64url,
    mldsa::MlDsa65Seed,
    slhdsa::{SLH_DSA_192S_SK_BYTES, SlhDsa192sSigningKey},
    trust::{OfflineRosterBundleV2, RootTrustPinFile, RosterEntryV2},
};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

fn usage_string() -> &'static str {
    "Usage:\n  \
     chinwag-pqc-ceremony init-root --out-dir <DIR> --release-sha256 <64HEX> [--epoch <N>=1] --seat <SEAT>:<ROLE> [--seat <SEAT>:<ROLE> ...] [--valid-days <D>=365] [--allow-live-cutover]\n  \
     chinwag-pqc-ceremony verify-roster --pin <PIN_JSON> --roster <ROSTER_JSON> --release-sha256 <64HEX> [--min-epoch <N>] [--allow-live-cutover]\n  \
     chinwag-pqc-ceremony rotate-roster --root-sk <ROOT_SK_BIN> --prev-roster <ROSTER_JSON> --out-roster <OUT_JSON> --epoch <N> --release-sha256 <64HEX> [--revoke-kid <64HEX> ...] [--valid-days <D>=365] [--allow-live-cutover]\n\n\
     init-root requires at least one --seat. There are no default seats. Repeat the flag to give a \
     seat more than one role; each SEAT:ROLE pair gets its own key.\n\n\
     Roles:\n  \
     human              a person: may send from the local console\n  \
     authorized_merger  may release other seats' claims after a merge\n  \
     release_signing    signs release artifacts\n  \
     bus_signing        signs bus messages\n\n\
     Example: --seat ALICE:human --seat ALICE:authorized_merger --seat BUILDER:bus_signing"
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs()
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_valid_ident_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Normalizes a path by resolving relative paths against `current_dir()`, canonicalizing the
/// longest existing ancestor (catching symlinks, `//`, and `..` traversal), and rebuilding clean
/// lexical components.
fn normalize_path_for_guard(path: &Path) -> Result<PathBuf, String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "REFUSED: parent-directory traversal ('..') is forbidden in ceremony paths: {}",
            path.display()
        ));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to resolve current_dir: {e}"))?
            .join(path)
    };
    if abs.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "REFUSED: parent-directory traversal ('..') is forbidden in ceremony paths: {}",
            abs.display()
        ));
    }

    let mut existing = abs.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while fs::symlink_metadata(&existing).is_err() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }
    // Fail closed if canonicalization of the longest existing ancestor fails.
    let base = fs::canonicalize(&existing).map_err(|e| {
        format!(
            "REFUSED: failed to canonicalize ancestor {} for {}: {e}",
            existing.display(),
            path.display()
        )
    })?;
    let mut joined = base;
    for seg in tail.into_iter().rev() {
        joined.push(seg);
    }

    let mut clean = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(
                    "REFUSED: unexpected parent-directory component after canonicalization"
                        .to_owned(),
                );
            }
            other => clean.push(other.as_os_str()),
        }
    }
    Ok(clean)
}

fn path_targets_live_signing(norm: &Path) -> bool {
    let comps: Vec<String> = norm
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();
    if comps.iter().any(|c| c.contains("owner_ed25519")) {
        return true;
    }
    for win in comps.windows(2) {
        if win[0] == ".chinwag" && win[1] == "signing" {
            return true;
        }
    }
    false
}

/// Universally refuses any path (direct, relative, `//`, or symlinked) targeting
/// `~/.chinwag/signing` or `owner_ed25519` unless `--allow-live-cutover` was explicitly passed.
fn refuse_live_signing_dir(path: &Path, allow_live: bool) -> Result<(), String> {
    if allow_live {
        return Ok(());
    }
    // Check raw lexical form AND resolved/canonicalized form so symlinked targets cannot bypass.
    if path_targets_live_signing(path) {
        return Err(
            "REFUSED: target path touches live ~/.chinwag/signing or owner_ed25519; pass --allow-live-cutover explicitly only for an approved live cutover."
                .to_owned(),
        );
    }
    let norm = normalize_path_for_guard(path)?;
    if path_targets_live_signing(&norm) {
        return Err(
            "REFUSED: resolved target path touches live ~/.chinwag/signing or owner_ed25519; pass --allow-live-cutover explicitly only for an approved live cutover."
                .to_owned(),
        );
    }
    Ok(())
}

/// Atomically creates a brand-new regular file with `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`,
/// exact initial permissions (`mode`), and `sync_all()`. Never overwrites existing files, never
/// follows symlinks (even dangling ones), and eliminates any transient `0644` window for secrets.
#[cfg(unix)]
fn write_new_file_atomic_nofollow(path: &Path, bytes: &[u8], mode_bits: u32) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags, open};

    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::from_raw_mode(mode_bits as rustix::fs::RawMode);
    let fd = open(path, flags, mode)
        .map_err(|e| format!("REFUSED atomic create_new nofollow {}: {e}", path.display()))?;
    let mut file = fs::File::from(fd);
    file.write_all(bytes)
        .map_err(|e| format!("write failed {}: {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync_all failed {}: {e}", path.display()))?;
    Ok(())
}

/// Reads an offline 96-byte `SLH-DSA-SHA2-192s` secret key with `O_NOFOLLOW`, verifying regular
/// file type, owner UID, `nlink == 1`, strict `0600` permissions, and exact length into a
/// `Zeroizing` buffer.
#[cfg(unix)]
fn read_0600_root_sk_nofollow(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    use rustix::fs::{Mode, OFlags, open};

    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("REFUSED root-sk open nofollow {}: {e}", path.display()))?;
    let file = fs::File::from(fd);
    let meta = file
        .metadata()
        .map_err(|e| format!("root-sk stat failed {}: {e}", path.display()))?;
    let euid = rustix::process::geteuid().as_raw();
    if !meta.is_file()
        || meta.uid() != euid
        || meta.nlink() != 1
        || (meta.mode() & 0o777) != 0o600
        || meta.len() != SLH_DSA_192S_SK_BYTES as u64
    {
        return Err(format!(
            "REFUSED unsafe root-sk custody {} (must be 0600 regular file, nlink==1, owned by euid, {} B)",
            path.display(),
            SLH_DSA_192S_SK_BYTES
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(SLH_DSA_192S_SK_BYTES));
    file.take((SLH_DSA_192S_SK_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("root-sk read failed {}: {e}", path.display()))?;
    if buf.len() != SLH_DSA_192S_SK_BYTES {
        return Err("REFUSED root-sk unexpected byte length".to_owned());
    }
    Ok(buf)
}

fn cmd_init_root(args: &[String]) -> Result<String, String> {
    let mut out_dir: Option<PathBuf> = None;
    let mut release_sha256: Option<String> = None;
    let mut epoch: u64 = 1;
    let mut valid_days: u64 = 365;
    let mut seats: Vec<(String, String)> = Vec::new();
    let mut allow_live = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                i += 1;
                out_dir = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| usage_string().to_owned())?,
                ));
            }
            "--release-sha256" => {
                i += 1;
                release_sha256 = Some(
                    args.get(i)
                        .ok_or_else(|| usage_string().to_owned())?
                        .clone(),
                );
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .ok_or_else(|| usage_string().to_owned())?
                    .parse()
                    .map_err(|_| "ERR: invalid --epoch".to_owned())?;
            }
            "--valid-days" => {
                i += 1;
                valid_days = args
                    .get(i)
                    .ok_or_else(|| usage_string().to_owned())?
                    .parse()
                    .map_err(|_| "ERR: invalid --valid-days".to_owned())?;
            }
            "--seat" => {
                i += 1;
                let spec = args.get(i).ok_or_else(|| usage_string().to_owned())?;
                let (seat, role) = spec
                    .split_once(':')
                    .ok_or_else(|| "ERR: --seat must be formatted as SEAT:ROLE".to_owned())?;
                seats.push((seat.to_ascii_uppercase(), role.to_owned()));
            }
            "--allow-live-cutover" => allow_live = true,
            _ => return Err(usage_string().to_owned()),
        }
        i += 1;
    }

    // Validate EVERY input strictly BEFORE creating any directories or writing any key material!
    if seats.is_empty() {
        return Err(format!(
            "ERR: init-root requires at least one --seat <SEAT>:<ROLE>\n{}",
            usage_string()
        ));
    }
    let out_dir = out_dir.ok_or_else(|| usage_string().to_owned())?;
    let release_sha = release_sha256.ok_or_else(|| usage_string().to_owned())?;
    if !is_valid_sha256_hex(&release_sha) {
        return Err("ERR: --release-sha256 must be 64 lowercase hex characters".to_owned());
    }
    if epoch == 0 {
        return Err("ERR: --epoch must be >= 1".to_owned());
    }
    if valid_days == 0 {
        return Err("ERR: --valid-days must be >= 1".to_owned());
    }
    let mut unique_seats: BTreeSet<(String, String)> = BTreeSet::new();
    let mut unique_seed_filenames: BTreeSet<String> = BTreeSet::new();
    for (seat, role) in &seats {
        if !is_valid_ident_segment(seat) || !is_valid_ident_segment(role) {
            return Err(format!(
                "ERR: invalid --seat '{seat}:{role}' (ASCII [A-Za-z0-9_-], 1..=64 bytes required)"
            ));
        }
        if !unique_seats.insert((seat.clone(), role.clone())) {
            return Err(format!("ERR: duplicate --seat '{seat}:{role}'"));
        }
        let seed_filename = format!(
            "{}_{}.seed",
            seat.to_ascii_lowercase(),
            role.to_ascii_lowercase()
        );
        if !unique_seed_filenames.insert(seed_filename.clone()) {
            return Err(format!(
                "ERR: colliding seed filename '{seed_filename}' across --seat flags"
            ));
        }
    }
    refuse_live_signing_dir(&out_dir, allow_live)?;
    if let Ok(meta) = fs::symlink_metadata(&out_dir)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "REFUSED: --out-dir must not be a symlink: {}",
            out_dir.display()
        ));
    }
    let seeds_dir = out_dir.join("seat-seeds");
    refuse_live_signing_dir(&seeds_dir, allow_live)?;
    if let Ok(meta) = fs::symlink_metadata(&seeds_dir)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "REFUSED: derived seat-seeds directory must not be a symlink: {}",
            seeds_dir.display()
        ));
    }

    // Generate all keys, pin, and signed roster in memory and self-verify BEFORE writing any file!
    let root_a = SlhDsa192sSigningKey::generate()
        .map_err(|e| format!("SLH-DSA Root A generation failed: {e}"))?;
    let root_a_pk = root_a.verifying_key();
    let root_a_sk = root_a.to_zeroizing_bytes();
    if root_a_sk.len() != SLH_DSA_192S_SK_BYTES {
        return Err("ERR: unexpected Root A secret length".to_owned());
    }

    let root_b = SlhDsa192sSigningKey::generate()
        .map_err(|e| format!("SLH-DSA Successor Root B generation failed: {e}"))?;
    let root_b_pk = root_b.verifying_key();
    let root_b_sk = root_b.to_zeroizing_bytes();
    if root_b_sk.len() != SLH_DSA_192S_SK_BYTES {
        return Err("ERR: unexpected Root B secret length".to_owned());
    }

    let issued = now_unix();
    let expires = issued.saturating_add(valid_days.saturating_mul(86_400));

    let mut generated_seeds: Vec<(String, MlDsa65Seed)> = Vec::with_capacity(seats.len());
    let mut entries = Vec::with_capacity(seats.len());
    for (seat, role) in &seats {
        let seed = MlDsa65Seed::generate()
            .map_err(|e| format!("ML-DSA-65 seed generation failed: {e}"))?;
        let seed_filename = format!(
            "{}_{}.seed",
            seat.to_ascii_lowercase(),
            role.to_ascii_lowercase()
        );
        entries.push(
            RosterEntryV2::new(seat, role, 1, &seed.verifying_key(), issued, expires)
                .map_err(|e| format!("build roster entry failed: {e}"))?,
        );
        generated_seeds.push((seed_filename, seed));
    }

    let pin = RootTrustPinFile::new(&root_a_pk, Some(release_sha.clone()), epoch, 1)
        .map_err(|e| format!("build RootTrustPinFile failed: {e}"))?;
    let pin_bytes = serde_json::to_vec_pretty(&pin).map_err(|e| format!("serialize pin: {e}"))?;

    let (_bundle, roster_bytes) = OfflineRosterBundleV2::sign_new(
        &root_a,
        epoch,
        epoch,
        issued,
        expires,
        Some(release_sha.clone()),
        Some(&root_b_pk),
        entries,
        vec![],
    )
    .map_err(|e| format!("sign OfflineRosterBundleV2 failed: {e}"))?;

    // Self-verify immediately against the newly generated 48 B pin & exact release SHA-256!
    let verified = OfflineRosterBundleV2::verify_bytes(
        &roster_bytes,
        &root_a_pk,
        epoch,
        Some(&release_sha),
        issued,
    )
    .map_err(|e| format!("self-verify initial offline roster failed: {e}"))?;

    // All cryptographic & policy checks succeeded -> persist atomically without ever overwriting!
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("create ceremony output dir {}: {e}", out_dir.display()))?;
    #[cfg(unix)]
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", out_dir.display()))?;

    fs::create_dir_all(&seeds_dir)
        .map_err(|e| format!("create seat-seeds dir {}: {e}", seeds_dir.display()))?;
    #[cfg(unix)]
    fs::set_permissions(&seeds_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", seeds_dir.display()))?;

    write_new_file_atomic_nofollow(&out_dir.join("root-a.sk"), &*root_a_sk, 0o600)?;
    write_new_file_atomic_nofollow(&out_dir.join("root-b.sk"), &*root_b_sk, 0o600)?;
    for (seed_filename, seed) in &generated_seeds {
        seed.write_new_0600_file_nofollow(&seeds_dir.join(seed_filename))
            .map_err(|e| format!("write 0600 NOFOLLOW seat seed {seed_filename}: {e}"))?;
    }
    write_new_file_atomic_nofollow(&out_dir.join("root-trust-pin.json"), &pin_bytes, 0o644)?;
    let roster_path = out_dir.join(format!("offline-roster-epoch{epoch}.json"));
    write_new_file_atomic_nofollow(&roster_path, &roster_bytes, 0o644)?;

    Ok(format!(
        "CEREMONY_INIT_OK root_a_kid={} root_a_pk_b64url={} root_b_kid={} epoch={} min_epoch={} seats={} roster_bytes={} pinned_release_sha256={}",
        hex::encode(root_a_pk.key_id()),
        encode_b64url(root_a_pk.as_bytes()),
        hex::encode(root_b_pk.key_id()),
        verified.roster_epoch,
        verified.min_roster_epoch,
        verified.active_keys.len(),
        roster_bytes.len(),
        release_sha
    ))
}

fn cmd_verify_roster(args: &[String]) -> Result<String, String> {
    let mut pin_path: Option<PathBuf> = None;
    let mut roster_path: Option<PathBuf> = None;
    let mut release_sha256: Option<String> = None;
    let mut min_epoch: Option<u64> = None;
    let mut allow_live = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pin" => {
                i += 1;
                pin_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| usage_string().to_owned())?,
                ));
            }
            "--roster" => {
                i += 1;
                roster_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| usage_string().to_owned())?,
                ));
            }
            "--release-sha256" => {
                i += 1;
                release_sha256 = Some(
                    args.get(i)
                        .ok_or_else(|| usage_string().to_owned())?
                        .clone(),
                );
            }
            "--min-epoch" => {
                i += 1;
                min_epoch = Some(
                    args.get(i)
                        .ok_or_else(|| usage_string().to_owned())?
                        .parse()
                        .map_err(|_| "ERR: invalid --min-epoch".to_owned())?,
                );
            }
            "--allow-live-cutover" => allow_live = true,
            _ => return Err(usage_string().to_owned()),
        }
        i += 1;
    }

    let pin_path = pin_path.ok_or_else(|| usage_string().to_owned())?;
    let roster_path = roster_path.ok_or_else(|| usage_string().to_owned())?;
    let release_sha = release_sha256.ok_or_else(|| usage_string().to_owned())?;
    if !is_valid_sha256_hex(&release_sha) {
        return Err("ERR: --release-sha256 must be 64 lowercase hex characters".to_owned());
    }
    refuse_live_signing_dir(&pin_path, allow_live)?;
    refuse_live_signing_dir(&roster_path, allow_live)?;

    let pin_raw = fs::read(&pin_path).map_err(|e| format!("read pin failed: {e}"))?;
    let pin: RootTrustPinFile =
        serde_json::from_slice(&pin_raw).map_err(|e| format!("parse pin failed: {e}"))?;
    let root_pk = pin
        .verify_pin(Some(&release_sha))
        .map_err(|e| format!("RootTrustPinFile verification failed: {e}"))?;

    // NEVER allow CLI --min-epoch to lower the pinned minimum roster epoch floor!
    if let Some(requested_floor) = min_epoch
        && requested_floor < pin.min_roster_epoch
    {
        return Err(format!(
            "REFUSED: --min-epoch ({requested_floor}) cannot lower pin.min_roster_epoch ({})",
            pin.min_roster_epoch
        ));
    }
    let floor = pin.min_roster_epoch.max(min_epoch.unwrap_or(0));

    let raw_roster = fs::read(&roster_path).map_err(|e| format!("read roster failed: {e}"))?;
    let verified = OfflineRosterBundleV2::verify_bytes(
        &raw_roster,
        &root_pk,
        floor,
        Some(&release_sha),
        now_unix(),
    )
    .map_err(|e| format!("OfflineRosterBundleV2 verification failed: {e}"))?;

    Ok(format!(
        "CEREMONY_VERIFY_OK root_kid={} epoch={} min_epoch={} entries={} revoked={} roster_bytes={} pinned_release_sha256={}",
        hex::encode(root_pk.key_id()),
        verified.roster_epoch,
        floor,
        verified.active_keys.len(),
        verified.revoked_ids.len(),
        raw_roster.len(),
        release_sha
    ))
}

fn cmd_rotate_roster(args: &[String]) -> Result<String, String> {
    let mut root_sk_path: Option<PathBuf> = None;
    let mut prev_roster_path: Option<PathBuf> = None;
    let mut out_roster_path: Option<PathBuf> = None;
    let mut epoch: Option<u64> = None;
    let mut release_sha256: Option<String> = None;
    let mut revoke_kids: Vec<String> = Vec::new();
    let mut valid_days: u64 = 365;
    let mut allow_live = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root-sk" => {
                i += 1;
                root_sk_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| usage_string().to_owned())?,
                ));
            }
            "--prev-roster" => {
                i += 1;
                prev_roster_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| usage_string().to_owned())?,
                ));
            }
            "--out-roster" => {
                i += 1;
                out_roster_path = Some(PathBuf::from(
                    args.get(i).ok_or_else(|| usage_string().to_owned())?,
                ));
            }
            "--epoch" => {
                i += 1;
                epoch = Some(
                    args.get(i)
                        .ok_or_else(|| usage_string().to_owned())?
                        .parse()
                        .map_err(|_| "ERR: invalid --epoch".to_owned())?,
                );
            }
            "--release-sha256" => {
                i += 1;
                release_sha256 = Some(
                    args.get(i)
                        .ok_or_else(|| usage_string().to_owned())?
                        .clone(),
                );
            }
            "--revoke-kid" => {
                i += 1;
                let kid = args
                    .get(i)
                    .ok_or_else(|| usage_string().to_owned())?
                    .clone();
                if !is_valid_sha256_hex(&kid) {
                    return Err("ERR: --revoke-kid must be 64 lowercase hex characters".to_owned());
                }
                revoke_kids.push(kid);
            }
            "--valid-days" => {
                i += 1;
                valid_days = args
                    .get(i)
                    .ok_or_else(|| usage_string().to_owned())?
                    .parse()
                    .map_err(|_| "ERR: invalid --valid-days".to_owned())?;
            }
            "--allow-live-cutover" => allow_live = true,
            _ => return Err(usage_string().to_owned()),
        }
        i += 1;
    }

    let root_sk_path = root_sk_path.ok_or_else(|| usage_string().to_owned())?;
    let prev_roster_path = prev_roster_path.ok_or_else(|| usage_string().to_owned())?;
    let out_roster_path = out_roster_path.ok_or_else(|| usage_string().to_owned())?;
    let next_epoch = epoch.ok_or_else(|| usage_string().to_owned())?;
    let release_sha = release_sha256.ok_or_else(|| usage_string().to_owned())?;
    if !is_valid_sha256_hex(&release_sha) {
        return Err("ERR: --release-sha256 must be 64 lowercase hex characters".to_owned());
    }
    if valid_days == 0 {
        return Err("ERR: --valid-days must be >= 1".to_owned());
    }
    refuse_live_signing_dir(&root_sk_path, allow_live)?;
    refuse_live_signing_dir(&prev_roster_path, allow_live)?;
    refuse_live_signing_dir(&out_roster_path, allow_live)?;

    let sk_bytes = read_0600_root_sk_nofollow(&root_sk_path)?;
    let root_sk = SlhDsa192sSigningKey::from_bytes(&sk_bytes)
        .map_err(|e| format!("parse SLH-DSA-SHA2-192s sk failed: {e}"))?;
    let root_pk = root_sk.verifying_key();

    let prev_raw = fs::read(&prev_roster_path).map_err(|e| format!("read prev roster: {e}"))?;
    let prev: OfflineRosterBundleV2 =
        serde_json::from_slice(&prev_raw).map_err(|e| format!("parse prev roster: {e}"))?;
    let prev_verified = OfflineRosterBundleV2::verify_bytes(
        &prev_raw,
        &root_pk,
        prev.min_roster_epoch,
        prev.bound_release_artifact_sha256.as_deref(),
        now_unix(),
    )
    .map_err(|e| format!("prev roster failed verification under root key: {e}"))?;

    if next_epoch <= prev_verified.roster_epoch {
        return Err(format!(
            "REFUSED: --epoch ({next_epoch}) must be strictly greater than previous epoch ({}) (never lower epoch floor)",
            prev_verified.roster_epoch
        ));
    }

    let mut revoked = prev.revoked_key_ids_sha256_hex.clone();
    for kid in &revoke_kids {
        if !revoked.contains(kid) {
            revoked.push(kid.clone());
        }
    }
    let kept_entries: Vec<RosterEntryV2> = prev
        .entries
        .into_iter()
        .filter(|e| !revoked.contains(&e.key_id_sha256_hex))
        .collect();

    let issued = now_unix();
    let expires = issued.saturating_add(valid_days.saturating_mul(86_400));
    let successor_pk = prev_verified.preauthorized_successor.as_ref();

    let (_bundle, next_bytes) = OfflineRosterBundleV2::sign_new(
        &root_sk,
        next_epoch,
        next_epoch,
        issued,
        expires,
        Some(release_sha.clone()),
        successor_pk,
        kept_entries,
        revoked,
    )
    .map_err(|e| format!("sign rotated OfflineRosterBundleV2 failed: {e}"))?;

    let verified = OfflineRosterBundleV2::verify_bytes(
        &next_bytes,
        &root_pk,
        next_epoch,
        Some(&release_sha),
        issued,
    )
    .map_err(|e| format!("self-verify rotated roster failed: {e}"))?;
    write_new_file_atomic_nofollow(&out_roster_path, &next_bytes, 0o644)?;

    Ok(format!(
        "CEREMONY_ROTATE_OK root_kid={} epoch={}->{} entries={} revoked={} roster_bytes={} pinned_release_sha256={}",
        hex::encode(root_pk.key_id()),
        prev_verified.roster_epoch,
        verified.roster_epoch,
        verified.active_keys.len(),
        verified.revoked_ids.len(),
        next_bytes.len(),
        release_sha
    ))
}

fn dispatch(args: &[String]) -> Result<String, String> {
    if args.is_empty() {
        return Err(usage_string().to_owned());
    }
    if args[0] == "help" || args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(usage_string().to_owned());
    }
    match args[0].as_str() {
        "init-root" => cmd_init_root(&args[1..]),
        "verify-roster" => cmd_verify_roster(&args[1..]),
        "rotate-roster" => cmd_rotate_roster(&args[1..]),
        _ => Err(usage_string().to_owned()),
    }
}

fn exit_code(result: &Result<String, String>) -> i32 {
    match result {
        Ok(_) => 0,
        Err(msg) if msg.starts_with("REFUSED:") => 3,
        Err(_) => 2,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = dispatch(&args);
    match &result {
        Ok(line) => println!("{line}"),
        Err(msg) => eprintln!("{msg}"),
    }
    std::process::exit(exit_code(&result));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const TEST_SHA: &str = "5d3ed264e24eb6e2b3bd340fb5d11c8b48ca5c319c89f7652205c5a92cf90804";

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn ceremony_init_epoch1_and_epoch2_verify_floor_and_rotate_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let dir1 = tmp.path().join("ep1");
        let out1 = dispatch(&s(&[
            "init-root",
            "--out-dir",
            dir1.to_str().unwrap(),
            "--release-sha256",
            TEST_SHA,
            "--epoch",
            "1",
            "--valid-days",
            "30",
            "--seat",
            "ALICE:human",
            "--seat",
            "PRIYA:authorized_merger",
        ]))
        .unwrap();
        assert!(out1.contains("CEREMONY_INIT_OK"));
        assert!(out1.contains("epoch=1 min_epoch=1"));
        assert_eq!(
            fs::metadata(dir1.join("root-a.sk")).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dir1.join("root-b.sk")).unwrap().mode() & 0o777,
            0o600
        );

        // Epoch >= 2 must also initialize & self-verify cleanly!
        let dir2 = tmp.path().join("ep2");
        let out2 = dispatch(&s(&[
            "init-root",
            "--out-dir",
            dir2.to_str().unwrap(),
            "--release-sha256",
            TEST_SHA,
            "--epoch",
            "2",
            "--valid-days",
            "30",
            "--seat",
            "ALICE:human",
        ]))
        .unwrap();
        assert!(out2.contains("epoch=2 min_epoch=2"));

        // verify-roster MUST refuse --min-epoch < pin.min_roster_epoch (floor downgrade)!
        let err_floor = dispatch(&s(&[
            "verify-roster",
            "--pin",
            dir2.join("root-trust-pin.json").to_str().unwrap(),
            "--roster",
            dir2.join("offline-roster-epoch2.json").to_str().unwrap(),
            "--release-sha256",
            TEST_SHA,
            "--min-epoch",
            "1",
        ]))
        .unwrap_err();
        assert!(err_floor.contains("REFUSED") && err_floor.contains("cannot lower"));

        // Valid verify-roster succeeds at pin floor
        let v_ok = dispatch(&s(&[
            "verify-roster",
            "--pin",
            dir2.join("root-trust-pin.json").to_str().unwrap(),
            "--roster",
            dir2.join("offline-roster-epoch2.json").to_str().unwrap(),
            "--release-sha256",
            TEST_SHA,
        ]))
        .unwrap();
        assert!(v_ok.contains("CEREMONY_VERIFY_OK"));

        // rotate-roster epoch <= prev fails closed; epoch 3 succeeds
        let r_bad = dispatch(&s(&[
            "rotate-roster",
            "--root-sk",
            dir2.join("root-a.sk").to_str().unwrap(),
            "--prev-roster",
            dir2.join("offline-roster-epoch2.json").to_str().unwrap(),
            "--out-roster",
            dir2.join("offline-roster-epoch2-dup.json")
                .to_str()
                .unwrap(),
            "--epoch",
            "2",
            "--release-sha256",
            TEST_SHA,
        ]))
        .unwrap_err();
        assert!(r_bad.contains("strictly greater"));

        let ep3_path = dir2.join("offline-roster-epoch3.json");
        let r_ok = dispatch(&s(&[
            "rotate-roster",
            "--root-sk",
            dir2.join("root-a.sk").to_str().unwrap(),
            "--prev-roster",
            dir2.join("offline-roster-epoch2.json").to_str().unwrap(),
            "--out-roster",
            ep3_path.to_str().unwrap(),
            "--epoch",
            "3",
            "--release-sha256",
            TEST_SHA,
        ]))
        .unwrap();
        assert!(r_ok.contains("epoch=2->3"));

        // Re-writing existing --out-roster MUST refuse overwrite!
        let r_overwrite = dispatch(&s(&[
            "rotate-roster",
            "--root-sk",
            dir2.join("root-a.sk").to_str().unwrap(),
            "--prev-roster",
            dir2.join("offline-roster-epoch2.json").to_str().unwrap(),
            "--out-roster",
            ep3_path.to_str().unwrap(),
            "--epoch",
            "3",
            "--release-sha256",
            TEST_SHA,
        ]))
        .unwrap_err();
        assert!(r_overwrite.contains("REFUSED atomic create_new nofollow"));
    }

    #[test]
    fn init_root_without_a_seat_exits_2_and_creates_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("ceremony");
        let base = [
            "init-root",
            "--out-dir",
            out.to_str().unwrap(),
            "--release-sha256",
            TEST_SHA,
        ];
        for seat_args in [
            &[][..],
            &["--seat"],
            &["--seat", ""],
            &["--seat", ":"],
            &["--seat", ":human"],
        ] {
            let result = dispatch(&s(&[&base[..], seat_args].concat()));
            assert_eq!(exit_code(&result), 2, "{seat_args:?}: {result:?}");
            assert_eq!(
                fs::read_dir(tmp.path()).unwrap().count(),
                0,
                "{seat_args:?}"
            );
        }
        assert!(
            dispatch(&s(&base))
                .unwrap_err()
                .contains("requires at least one --seat")
        );
    }

    #[test]
    fn help_succeeds_and_lists_the_roles() {
        for args in [&["--help"][..], &["init-root", "--help"]] {
            let help = dispatch(&s(args)).unwrap();
            for role in [
                "human",
                "authorized_merger",
                "release_signing",
                "bus_signing",
            ] {
                assert!(help.contains(role), "{role}");
            }
            assert!(!help.contains("Wave"));
        }
    }

    #[test]
    fn ceremony_refuses_bad_inputs_symlinks_loose_sk_and_live_signing_paths() {
        let tmp = tempfile::tempdir().unwrap();

        // Pre-write validation catches --epoch 0, --valid-days 0, path-traversal --seat, duplicate --seat
        // WITHOUT creating the output directory!
        for bad_args in [
            vec![
                "init-root",
                "--out-dir",
                "x",
                "--release-sha256",
                TEST_SHA,
                "--epoch",
                "0",
                "--seat",
                "ALICE:human",
            ],
            vec![
                "init-root",
                "--out-dir",
                "x",
                "--release-sha256",
                TEST_SHA,
                "--valid-days",
                "0",
                "--seat",
                "ALICE:human",
            ],
            vec![
                "init-root",
                "--out-dir",
                "x",
                "--release-sha256",
                TEST_SHA,
                "--seat",
                "../evil:bus",
            ],
            vec![
                "init-root",
                "--out-dir",
                "x",
                "--release-sha256",
                TEST_SHA,
                "--seat",
                "RUST:bus",
                "--seat",
                "RUST:bus",
            ],
        ] {
            let target = tmp.path().join(format!("bad_{}", bad_args.len()));
            let mut v = s(&bad_args);
            v[2] = target.to_str().unwrap().to_owned();
            assert!(dispatch(&v).is_err());
            assert!(
                !target.exists(),
                "invalid args must fail before writing any files"
            );
        }

        // Universal live ~/.chinwag/signing refusal across ALL 3 subcommands (including // and symlinks!)
        let fake_live = tmp.path().join(".chinwag").join("signing");
        fs::create_dir_all(&fake_live).unwrap();
        let symlink_to_live = tmp.path().join("sneaky-link");
        symlink(&fake_live, &symlink_to_live).unwrap();

        assert!(refuse_live_signing_dir(&fake_live.join("out"), false).is_err());
        assert!(refuse_live_signing_dir(&symlink_to_live.join("out"), false).is_err());
        assert!(
            refuse_live_signing_dir(&symlink_to_live.join("missing").join("..").join("x"), false)
                .is_err()
        );
        assert!(refuse_live_signing_dir(Path::new("/tmp//.chinwag//signing/x"), false).is_err());
        assert!(refuse_live_signing_dir(Path::new("/tmp/owner_ed25519"), false).is_err());
        assert!(refuse_live_signing_dir(&fake_live.join("out"), true).is_ok());

        // Pre-existing symlinked seat-seeds directory & colliding seat filenames MUST fail before writing!
        let sym_out = tmp.path().join("sym-seeds-parent");
        fs::create_dir_all(&sym_out).unwrap();
        symlink(&fake_live, sym_out.join("seat-seeds")).unwrap();
        assert!(
            dispatch(&s(&[
                "init-root",
                "--out-dir",
                sym_out.to_str().unwrap(),
                "--release-sha256",
                TEST_SHA,
                "--seat",
                "ALICE:human",
            ]))
            .is_err()
        );
        assert!(!sym_out.join("root-a.sk").exists());

        let collide_out = tmp.path().join("collide");
        assert!(
            dispatch(&s(&[
                "init-root",
                "--out-dir",
                collide_out.to_str().unwrap(),
                "--release-sha256",
                TEST_SHA,
                "--seat",
                "A_B:C",
                "--seat",
                "A:B_C",
            ]))
            .is_err()
        );
        assert!(!collide_out.exists());

        // Exact 0600 mode check rejects 0700 & 0644 on root-sk!
        let dir = tmp.path().join("custody");
        dispatch(&s(&[
            "init-root",
            "--out-dir",
            dir.to_str().unwrap(),
            "--release-sha256",
            TEST_SHA,
            "--seat",
            "ALICE:human",
        ]))
        .unwrap();

        let dangling = dir.join("dangling.json");
        symlink(dir.join("nonexistent-target"), &dangling).unwrap();
        assert!(write_new_file_atomic_nofollow(&dangling, b"{}", 0o644).is_err());

        let sk_symlink = dir.join("root-a-link.sk");
        symlink(dir.join("root-a.sk"), &sk_symlink).unwrap();
        assert!(read_0600_root_sk_nofollow(&sk_symlink).is_err());

        let loose_sk = dir.join("loose.sk");
        fs::copy(dir.join("root-a.sk"), &loose_sk).unwrap();
        fs::set_permissions(&loose_sk, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_0600_root_sk_nofollow(&loose_sk).is_err());

        let exec_sk = dir.join("exec.sk");
        fs::copy(dir.join("root-a.sk"), &exec_sk).unwrap();
        fs::set_permissions(&exec_sk, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_0600_root_sk_nofollow(&exec_sk).is_err());
    }
}
