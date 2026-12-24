// Copyright 2026 Emun Labs, Inc.
// 1401 Lavaca St STE 81335, Austin, TX 78701
// SPDX-License-Identifier: Apache-2.0

//! Offline `SLH-DSA-SHA2-192s` Root Ceremony & Zero-Rebuild Roster Tool (`CHWG-PQC-01` Wave 5C).
//!
//! Binds a `48 B` `SLH-DSA-SHA2-192s` `RootTrustPinFile` and `<= 2 MiB` `OfflineRosterBundleV2`
//! directly to an exact `5B` release binary SHA-256 without recompiling any binary.
//! Refuses to touch `~/.chinwag/signing` unless `--allow-live-cutover` is passed explicitly.

#![forbid(unsafe_code)]

use chinwag_pqc::{
    encode_b64url,
    mldsa::MlDsa65Seed,
    slhdsa::{SLH_DSA_192S_SK_BYTES, SlhDsa192sSigningKey},
    trust::{OfflineRosterBundleV2, RootTrustPinFile, RosterEntryV2},
};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

fn usage_and_exit() -> ! {
    eprintln!(
        "Usage:\n  \
         chinwag-pqc-ceremony init-root --out-dir <DIR> --release-sha256 <64HEX> [--epoch <N>] [--valid-days <D>] [--seat <SEAT>:<ROLE> ...] [--allow-live-cutover]\n  \
         chinwag-pqc-ceremony verify-roster --pin <PIN_JSON> --roster <ROSTER_JSON> --release-sha256 <64HEX> [--min-epoch <N>]\n  \
         chinwag-pqc-ceremony rotate-roster --root-sk <ROOT_SK_BIN> --prev-roster <ROSTER_JSON> --out-roster <OUT_JSON> --epoch <N> --release-sha256 <64HEX> [--revoke-kid <64HEX> ...] [--valid-days <D>]"
    );
    std::process::exit(2);
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs()
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn refuse_live_signing_dir(path: &Path, allow_live: bool) {
    if allow_live {
        return;
    }
    let s = path.to_string_lossy();
    if s.contains(".chinwag/signing") || s.contains("owner_ed25519") {
        eprintln!(
            "REFUSED: target path touches live ~/.chinwag/signing; pass --allow-live-cutover explicitly only at Wave 5C."
        );
        std::process::exit(3);
    }
}

fn write_0600_new_file(path: &Path, bytes: &[u8]) {
    if path.exists() {
        eprintln!("REFUSED: output file already exists (never overwrite keys): {}", path.display());
        std::process::exit(4);
    }
    fs::write(path, bytes).expect("write private output");
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

fn cmd_init_root(args: &[String]) {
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
                out_dir = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage_and_exit())));
            }
            "--release-sha256" => {
                i += 1;
                release_sha256 = Some(args.get(i).unwrap_or_else(|| usage_and_exit()).clone());
            }
            "--epoch" => {
                i += 1;
                epoch = args
                    .get(i)
                    .unwrap_or_else(|| usage_and_exit())
                    .parse()
                    .expect("invalid --epoch");
            }
            "--valid-days" => {
                i += 1;
                valid_days = args
                    .get(i)
                    .unwrap_or_else(|| usage_and_exit())
                    .parse()
                    .expect("invalid --valid-days");
            }
            "--seat" => {
                i += 1;
                let spec = args.get(i).unwrap_or_else(|| usage_and_exit());
                let (seat, role) = spec
                    .split_once(':')
                    .expect("--seat must be formatted as SEAT:ROLE");
                seats.push((seat.to_ascii_uppercase(), role.to_owned()));
            }
            "--allow-live-cutover" => allow_live = true,
            _ => usage_and_exit(),
        }
        i += 1;
    }

    let out_dir = out_dir.unwrap_or_else(|| usage_and_exit());
    let release_sha = release_sha256.unwrap_or_else(|| usage_and_exit());
    if !is_valid_sha256_hex(&release_sha) {
        eprintln!("ERR: --release-sha256 must be 64 lowercase hex characters");
        std::process::exit(2);
    }
    refuse_live_signing_dir(&out_dir, allow_live);
    fs::create_dir_all(&out_dir).expect("create ceremony output dir");
    #[cfg(unix)]
    fs::set_permissions(&out_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 out-dir");

    let seeds_dir = out_dir.join("seat-seeds");
    fs::create_dir_all(&seeds_dir).expect("create seat-seeds dir");
    #[cfg(unix)]
    fs::set_permissions(&seeds_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 seeds");

    if seats.is_empty() {
        seats.push(("GEMINI-PM".to_owned(), "bus_signing".to_owned()));
        seats.push(("WORKHORSE".to_owned(), "bus_signing".to_owned()));
    }

    let root_a = SlhDsa192sSigningKey::generate().expect("generate SLH-DSA-SHA2-192s Root A");
    let root_a_pk = root_a.verifying_key();
    let root_a_sk = root_a.to_zeroizing_bytes();
    assert_eq!(root_a_sk.len(), SLH_DSA_192S_SK_BYTES);

    let root_b =
        SlhDsa192sSigningKey::generate().expect("generate SLH-DSA-SHA2-192s Successor Root B");
    let root_b_pk = root_b.verifying_key();
    let root_b_sk = root_b.to_zeroizing_bytes();
    assert_eq!(root_b_sk.len(), SLH_DSA_192S_SK_BYTES);

    write_0600_new_file(&out_dir.join("root-a.sk"), &*root_a_sk);
    write_0600_new_file(&out_dir.join("root-b.sk"), &*root_b_sk);

    let issued = now_unix();
    let expires = issued.saturating_add(valid_days.saturating_mul(86_400));

    let mut entries = Vec::with_capacity(seats.len());
    for (seat, role) in &seats {
        let seed = MlDsa65Seed::generate().expect("generate ML-DSA-65 seed");
        let seed_filename = format!("{}_{}.seed", seat.to_ascii_lowercase(), role);
        seed.write_new_0600_file_nofollow(&seeds_dir.join(seed_filename))
            .expect("write 0600 NOFOLLOW seat seed");
        entries.push(
            RosterEntryV2::new(seat, role, 1, &seed.verifying_key(), issued, expires)
                .expect("build roster entry"),
        );
    }

    let pin = RootTrustPinFile::new(&root_a_pk, Some(release_sha.clone()), epoch, 1)
        .expect("build RootTrustPinFile");
    let pin_bytes = serde_json::to_vec_pretty(&pin).expect("serialize pin");
    fs::write(out_dir.join("root-trust-pin.json"), &pin_bytes).expect("write root-trust-pin.json");

    let (_bundle, roster_bytes) = OfflineRosterBundleV2::sign_new(
        &root_a,
        epoch,
        1,
        issued,
        expires,
        Some(release_sha.clone()),
        Some(&root_b_pk),
        entries,
        vec![],
    )
    .expect("sign OfflineRosterBundleV2");

    // Self-verify immediately against the newly generated 48 B pin & exact 5B SHA-256!
    let verified = OfflineRosterBundleV2::verify_bytes(
        &roster_bytes,
        &root_a_pk,
        epoch,
        Some(&release_sha),
        issued,
    )
    .expect("self-verify initial offline roster");

    let roster_path = out_dir.join(format!("offline-roster-epoch{epoch}.json"));
    fs::write(&roster_path, &roster_bytes).expect("write offline roster");

    println!(
        "CEREMONY_INIT_OK root_a_kid={} root_a_pk_b64url={} root_b_kid={} epoch={} seats={} roster_bytes={} pinned_release_sha256={}",
        hex::encode(root_a_pk.key_id()),
        encode_b64url(root_a_pk.as_bytes()),
        hex::encode(root_b_pk.key_id()),
        verified.roster_epoch,
        verified.active_keys.len(),
        roster_bytes.len(),
        release_sha
    );
}

fn cmd_verify_roster(args: &[String]) {
    let mut pin_path: Option<PathBuf> = None;
    let mut roster_path: Option<PathBuf> = None;
    let mut release_sha256: Option<String> = None;
    let mut min_epoch: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pin" => {
                i += 1;
                pin_path = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage_and_exit())));
            }
            "--roster" => {
                i += 1;
                roster_path = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage_and_exit())));
            }
            "--release-sha256" => {
                i += 1;
                release_sha256 = Some(args.get(i).unwrap_or_else(|| usage_and_exit()).clone());
            }
            "--min-epoch" => {
                i += 1;
                min_epoch = Some(
                    args.get(i)
                        .unwrap_or_else(|| usage_and_exit())
                        .parse()
                        .expect("invalid --min-epoch"),
                );
            }
            _ => usage_and_exit(),
        }
        i += 1;
    }

    let pin_path = pin_path.unwrap_or_else(|| usage_and_exit());
    let roster_path = roster_path.unwrap_or_else(|| usage_and_exit());
    let release_sha = release_sha256.unwrap_or_else(|| usage_and_exit());
    if !is_valid_sha256_hex(&release_sha) {
        eprintln!("ERR: --release-sha256 must be 64 lowercase hex characters");
        std::process::exit(2);
    }

    let pin: RootTrustPinFile =
        serde_json::from_slice(&fs::read(&pin_path).expect("read pin")).expect("parse pin");
    let root_pk = pin
        .verify_pin(Some(&release_sha))
        .expect("RootTrustPinFile verification failed");
    let floor = min_epoch.unwrap_or(pin.min_roster_epoch);
    let raw_roster = fs::read(&roster_path).expect("read roster");
    let verified = OfflineRosterBundleV2::verify_bytes(
        &raw_roster,
        &root_pk,
        floor,
        Some(&release_sha),
        now_unix(),
    )
    .expect("OfflineRosterBundleV2 verification failed");

    println!(
        "CEREMONY_VERIFY_OK root_kid={} epoch={} entries={} revoked={} roster_bytes={} pinned_release_sha256={}",
        hex::encode(root_pk.key_id()),
        verified.roster_epoch,
        verified.active_keys.len(),
        verified.revoked_ids.len(),
        raw_roster.len(),
        release_sha
    );
}

fn cmd_rotate_roster(args: &[String]) {
    let mut root_sk_path: Option<PathBuf> = None;
    let mut prev_roster_path: Option<PathBuf> = None;
    let mut out_roster_path: Option<PathBuf> = None;
    let mut epoch: Option<u64> = None;
    let mut release_sha256: Option<String> = None;
    let mut revoke_kids: Vec<String> = Vec::new();
    let mut valid_days: u64 = 365;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root-sk" => {
                i += 1;
                root_sk_path = Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage_and_exit())));
            }
            "--prev-roster" => {
                i += 1;
                prev_roster_path =
                    Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage_and_exit())));
            }
            "--out-roster" => {
                i += 1;
                out_roster_path =
                    Some(PathBuf::from(args.get(i).unwrap_or_else(|| usage_and_exit())));
            }
            "--epoch" => {
                i += 1;
                epoch = Some(
                    args.get(i)
                        .unwrap_or_else(|| usage_and_exit())
                        .parse()
                        .expect("invalid --epoch"),
                );
            }
            "--release-sha256" => {
                i += 1;
                release_sha256 = Some(args.get(i).unwrap_or_else(|| usage_and_exit()).clone());
            }
            "--revoke-kid" => {
                i += 1;
                let kid = args.get(i).unwrap_or_else(|| usage_and_exit()).clone();
                if !is_valid_sha256_hex(&kid) {
                    eprintln!("ERR: --revoke-kid must be 64 lowercase hex characters");
                    std::process::exit(2);
                }
                revoke_kids.push(kid);
            }
            "--valid-days" => {
                i += 1;
                valid_days = args
                    .get(i)
                    .unwrap_or_else(|| usage_and_exit())
                    .parse()
                    .expect("invalid --valid-days");
            }
            _ => usage_and_exit(),
        }
        i += 1;
    }

    let root_sk_path = root_sk_path.unwrap_or_else(|| usage_and_exit());
    let prev_roster_path = prev_roster_path.unwrap_or_else(|| usage_and_exit());
    let out_roster_path = out_roster_path.unwrap_or_else(|| usage_and_exit());
    let next_epoch = epoch.unwrap_or_else(|| usage_and_exit());
    let release_sha = release_sha256.unwrap_or_else(|| usage_and_exit());
    if !is_valid_sha256_hex(&release_sha) {
        eprintln!("ERR: --release-sha256 must be 64 lowercase hex characters");
        std::process::exit(2);
    }

    let sk_bytes = fs::read(&root_sk_path).expect("read root sk");
    let root_sk = SlhDsa192sSigningKey::from_bytes(&sk_bytes).expect("parse SLH-DSA-SHA2-192s sk");
    let root_pk = root_sk.verifying_key();

    let prev_raw = fs::read(&prev_roster_path).expect("read prev roster");
    let prev: OfflineRosterBundleV2 =
        serde_json::from_slice(&prev_raw).expect("parse prev OfflineRosterBundleV2");
    let prev_verified = OfflineRosterBundleV2::verify_bytes(
        &prev_raw,
        &root_pk,
        prev.min_roster_epoch,
        prev.bound_release_artifact_sha256.as_deref(),
        now_unix(),
    )
    .expect("prev roster failed verification under root key");

    if next_epoch <= prev_verified.roster_epoch {
        eprintln!(
            "REFUSED: --epoch ({next_epoch}) must be strictly greater than previous epoch ({}) (never lower epoch floor)",
            prev_verified.roster_epoch
        );
        std::process::exit(5);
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
    .expect("sign rotated OfflineRosterBundleV2");

    let verified = OfflineRosterBundleV2::verify_bytes(
        &next_bytes,
        &root_pk,
        next_epoch,
        Some(&release_sha),
        issued,
    )
    .expect("self-verify rotated roster");
    fs::write(&out_roster_path, &next_bytes).expect("write rotated roster");

    println!(
        "CEREMONY_ROTATE_OK root_kid={} epoch={}->{} entries={} revoked={} roster_bytes={} pinned_release_sha256={}",
        hex::encode(root_pk.key_id()),
        prev_verified.roster_epoch,
        verified.roster_epoch,
        verified.active_keys.len(),
        verified.revoked_ids.len(),
        next_bytes.len(),
        release_sha
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage_and_exit();
    }
    match args[1].as_str() {
        "init-root" => cmd_init_root(&args[2..]),
        "verify-roster" => cmd_verify_roster(&args[2..]),
        "rotate-roster" => cmd_rotate_roster(&args[2..]),
        _ => usage_and_exit(),
    }
}
