//! Local rehearsal. The verifier trusts its pre-provisioned public key and private state
//! directory. No network, provider credentials or production identities. Hardware output is opt-in.
#![forbid(unsafe_code)]
mod field;
mod ledger;
mod pi;
mod pico;
use ml_dsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use ml_dsa::{Generate, Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem},
};
use std::{
    env, fs,
    io::{self, Write},
    path::Path,
    process::{Command, ExitCode},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Accepted(u8),
    Invalid,
    Duplicate,
}
fn receive(root: &Path) -> Result<Verdict> {
    for (file, cap) in [("trust.pub", 4096), ("command", 40), ("command.sig", 3309)] {
        let info = root.join(file).symlink_metadata()?;
        if !info.is_file() || info.len() > cap {
            return Ok(Verdict::Invalid);
        }
    }
    let pk = fs::read(root.join("trust.pub"))?;
    let vk = VerifyingKey::<MlDsa65>::from_public_key_der(&pk).map_err(|_| "invalid trust file")?;
    let cmd = fs::read(root.join("command"))?;
    let raw = fs::read(root.join("command.sig"))?;
    let Ok(sig) = Signature::<MlDsa65>::try_from(raw.as_slice()) else {
        return Ok(Verdict::Invalid);
    };
    if vk.verify(&cmd, &sig).is_err() {
        return Ok(Verdict::Invalid);
    }
    // A request ID is exactly 16 random bytes printed as lowercase hex.
    let (channel, id) = match cmd.as_slice() {
        [
            b'L',
            b'I',
            b'G',
            b'H',
            b'T',
            b' ',
            ch @ (b'1' | b'2'),
            b' ',
            id @ ..,
        ] => (*ch - b'0', id),
        _ => return Ok(Verdict::Invalid),
    };
    if !ledger::canonical_id(std::str::from_utf8(id).unwrap_or_default()) {
        return Ok(Verdict::Invalid);
    }
    if !ledger::claim(root, std::str::from_utf8(id)?)? {
        return Ok(Verdict::Duplicate);
    }
    Ok(Verdict::Accepted(channel))
}
fn setup(root: &Path) -> Result<Vec<u8>> {
    ledger::init(root)?;
    let key = SigningKey::<MlDsa65>::generate();
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| "random unavailable")?;
    let id = u128::from_be_bytes(random);
    let cmd = format!("LIGHT 1 {id:032x}").into_bytes();
    let sig: Signature<MlDsa65> = key.try_sign(&cmd).map_err(|_| "signing unavailable")?;
    fs::write(
        root.join("trust.pub"),
        key.verifying_key()
            .to_public_key_der()
            .map_err(|_| "public key export failed")?
            .as_bytes(),
    )?;
    fs::write(root.join("command.sig"), sig.encode().as_slice())?;
    fs::write(root.join("command"), &cmd)?;
    Ok(cmd)
}
fn run_once(root: &Path, code: i32, expected: &str, count: usize) -> Result<()> {
    let output = Command::new(env::current_exe()?)
        .arg("receive")
        .current_dir(root)
        .output()?;
    if output.status.code() != Some(code)
        || output.stdout != format!("{expected}\n").as_bytes()
        || !output.stderr.is_empty()
        || fs::read_dir(root.join("received"))?.count() != count
    {
        return Err("receiver failed its expected check".into());
    }
    Ok(())
}
fn line(text: &str, slow: bool) -> Result<()> {
    println!("{text}");
    io::stdout().flush()?;
    if slow {
        std::thread::sleep(std::time::Duration::from_millis(2000))
    }
    Ok(())
}
fn rehearse(slow: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let host = if cfg!(target_os = "macos") {
        "Mac"
    } else {
        "host"
    };
    line(
        &format!("CHINWAG   /   OFFLINE REHEARSAL   ·   Simulated lamp on this {host}"),
        slow,
    )?;
    // Separate library self-check. The command is signed in clear.
    {
        let (dk, ek) = MlKem768::generate_keypair();
        let (ct, key) = ek.encapsulate();
        let a = Zeroizing::new(key);
        let b = Zeroizing::new(dk.decapsulate(&ct));
        if !bool::from(a.as_slice().ct_eq(b.as_slice())) {
            return Err("KEM self-check failed".into());
        }
    }
    line(
        "SELF-TEST     ML-KEM-768     Two local roles derived the same key.",
        slow,
    )?;
    let cmd = setup(root)?;
    let mut changed = cmd.clone();
    changed[6] = b'2';
    fs::write(root.join("command"), changed)?;
    run_once(root, 2, "REJECT", 0)?;
    line(
        "01  CHANGED   LIGHT 2       ML-DSA-65 rejected the edit.   ○ OFF",
        slow,
    )?;
    fs::write(root.join("command"), &cmd)?;
    run_once(root, 0, "SIMULATED LIGHT 1", 1)?;
    line(
        "02  ORIGINAL  LIGHT 1       Signature verified.           ● ONE FLASH",
        slow,
    )?;
    run_once(root, 3, "REPLAY", 1)?;
    line(
        "03  RESTART   Same request  Already recorded.             ○ OFF",
        slow,
    )?;
    line(
        "PASS   /   Three receiver processes. One simulated flash.",
        false,
    )?;
    Ok(())
}
fn main() -> ExitCode {
    let mut words = env::args_os().skip(1).peekable();
    let audit = words.peek().is_some_and(|mode| mode == "audit-json");
    let Ok(args) = words
        .map(|w| w.into_string())
        .collect::<std::result::Result<Vec<_>, _>>()
    else {
        if audit {
            return ExitCode::from(field::invalid_audit());
        }
        eprintln!("Expected UTF-8 arguments");
        return ExitCode::from(4);
    };
    match args.as_slice() {
        [mode] if mode == "init" => match ledger::init(Path::new(".")) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => {
                eprintln!("Cannot initialize journal. Use a new private directory.");
                ExitCode::from(4)
            }
        },
        [mode] if mode == "receive" => match receive(Path::new(".")) {
            Ok(Verdict::Accepted(channel)) => {
                println!("SIMULATED LIGHT {channel}");
                ExitCode::SUCCESS
            }
            Ok(Verdict::Invalid) => {
                println!("REJECT");
                ExitCode::from(2)
            }
            Ok(Verdict::Duplicate) => {
                println!("REPLAY");
                ExitCode::from(3)
            }
            Err(_) => {
                eprintln!("Receiver unavailable. No simulated effect.");
                ExitCode::from(4)
            }
        },
        [] | [_] if args.is_empty() || args[0] == "--present" => match rehearse(!args.is_empty()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("HELD   {e}");
                ExitCode::FAILURE
            }
        },
        [mode, ..]
            if matches!(
                mode.as_str(),
                "v2-provision"
                    | "v2-prepare"
                    | "v2-enroll"
                    | "v2-pin"
                    | "v2-disconnect"
                    | "v2-queue"
                    | "v2-approve"
                    | "v2-begin"
                    | "v2-issue"
                    | "v2-revoke"
                    | "v2-sync"
                    | "v2-drain"
                    | "provision"
                    | "prepare"
                    | "enroll"
                    | "pack"
                    | "approve"
                    | "approve-pi"
                    | "approve-pico"
                    | "apply"
                    | "apply-pi"
                    | "apply-pico"
                    | "verify"
                    | "inspect"
                    | "inspect-json"
                    | "audit-json"
            ) =>
        {
            match field::run(&args) {
                Ok(code) => ExitCode::from(code),
                Err(e) => {
                    eprintln!("HELD {e}");
                    ExitCode::from(4)
                }
            }
        }
        _ => {
            eprintln!("usage: room-light [--present | init | receive]");
            eprintln!(
                "field commands (see README.md for arguments): {}",
                field::COMMANDS
            );
            ExitCode::from(64)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn valid_once_after_modified_command() -> Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path();
        let mut cmd = setup(p)?;
        cmd[6] = b'2';
        fs::write(p.join("command"), &cmd)?;
        assert_eq!(receive(p)?, Verdict::Invalid);
        assert_eq!(fs::read_dir(p.join("received"))?.count(), 0);
        cmd[6] = b'1';
        fs::write(p.join("command"), cmd)?;
        assert_eq!(receive(p)?, Verdict::Accepted(1));
        assert_eq!(receive(p)?, Verdict::Duplicate);
        Ok(())
    }
    #[test]
    fn signed_second_channel_is_preserved() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let mut bytes = setup(root)?;
        bytes[6] = b'2';
        let key = SigningKey::<MlDsa65>::generate();
        let sig: Signature<MlDsa65> = key.try_sign(&bytes).map_err(|_| "signature")?;
        fs::write(root.join("command"), bytes)?;
        fs::write(root.join("command.sig"), sig.encode().as_slice())?;
        fs::write(
            root.join("trust.pub"),
            key.verifying_key()
                .to_public_key_der()
                .map_err(|_| "key")?
                .as_bytes(),
        )?;
        assert_eq!(receive(root)?, Verdict::Accepted(2));
        assert_eq!(receive(root)?, Verdict::Duplicate);
        Ok(())
    }
    #[test]
    fn changed_trust_key() -> Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path();
        setup(p)?;
        fs::write(
            p.join("trust.pub"),
            SigningKey::<MlDsa65>::generate()
                .verifying_key()
                .to_public_key_der()
                .map_err(|_| "public key export failed")?
                .as_bytes(),
        )?;
        assert_eq!(receive(p)?, Verdict::Invalid);
        Ok(())
    }
    #[test]
    fn malformed_signature() -> Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path();
        setup(p)?;
        fs::write(p.join("command.sig"), [1, 2, 3])?;
        assert_eq!(receive(p)?, Verdict::Invalid);
        Ok(())
    }
    #[test]
    fn no_state_holds() -> Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path();
        setup(p)?;
        fs::remove_dir(p.join("received"))?;
        assert!(receive(p).is_err());
        Ok(())
    }
    #[test]
    fn concurrent_arrival() -> Result<()> {
        let d = tempfile::tempdir()?;
        let p = d.path();
        setup(p)?;
        let results = std::thread::scope(|s| {
            let a = s.spawn(|| receive(p).unwrap());
            let b = s.spawn(|| receive(p).unwrap());
            [a.join().unwrap(), b.join().unwrap()]
        });
        assert!(results.contains(&Verdict::Accepted(1)) && results.contains(&Verdict::Duplicate));
        Ok(())
    }
}
