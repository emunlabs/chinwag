//! One read-only operation. The standalone command never invokes the receiver.
#![forbid(unsafe_code)]
use std::{path::Path, process::ExitCode};

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 1 && args[0] == "--help" {
        println!(
            "chinwag-audit TRUST REQUEST REPORT [REPORT ...]\nchinwag-audit --authority TRUST BUNDLE [BUNDLE ...]\nVerify historical evidence offline. Successor grants must match the signed policy.\nExit 0 can include a signed refusal.\nExit 4 means stop. Neither status permits a retry."
        );
        return ExitCode::SUCCESS;
    }
    let paths: Option<Vec<_>> = args.iter().map(|s| s.to_str()).collect();
    let audit = match paths.as_deref().unwrap_or_default() {
        ["--authority", dir, files @ ..] => {
            let bundles: Vec<_> = files.iter().map(Path::new).collect();
            chinwag_audit::authority::audit(Path::new(dir), &bundles)
        }
        args => chinwag_audit::audit_args(args),
    };
    println!("{}", audit.json());
    ExitCode::from(audit.exit_code())
}
