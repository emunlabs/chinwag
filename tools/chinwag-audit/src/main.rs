//! One read-only operation. The standalone command never invokes the receiver.
#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() == 1 && args[0] == "--help" {
        println!(
            "chinwag-audit TRUST REQUEST REPORT [REPORT ...]\nVerify historical evidence offline. Exit 0 can include a signed refusal.\nExit 4 means stop. Neither status permits a retry."
        );
        return ExitCode::SUCCESS;
    }
    let paths: Option<Vec<_>> = args.iter().map(|s| s.to_str()).collect();
    let audit = chinwag_audit::audit_args(paths.as_deref().unwrap_or_default());
    println!("{}", audit.json());
    ExitCode::from(audit.exit_code())
}
