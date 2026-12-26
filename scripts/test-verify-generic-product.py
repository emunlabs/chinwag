#!/usr/bin/env python3
"""
Paired Pass/Fail Self-Test Suite for `verify-generic-product.py` (ADR-014).

Verifies:
  1. Clean synthetic `ACME Corp` repo + allowlisted `examples/pico2w-indicator/` + legal attribution PASSES (exit 0).
  2. Negative sanitizer test tagged `// adr-014-allow: negative-sanitizer-test` inside `#[cfg(test)]` PASSES (exit 0),
     while the same tag in production code FAILS (exit 78).
  3. Every attack class independently FAILS closed with exit 78:
     - Rust `concat!("bri", "an")` and `concat!("node 1 · mac st", "udio")` smuggling (GEN-08)
     - Hardcoded `is_human` name check & `/Users/alice_builder` path (GEN-01)
     - Hardcoded Cloudflare Account ID & `emunlabs-backups` (GEN-02)
     - Compiled `CANONICAL_SEAT_PUBKEYS` & `include_str!("...allowed_signers")` (GEN-03)
     - Hardcoded internal seat `GEMINI-PM` / `INFRAJR` (GEN-04)
     - Hardware role `serve-studio` & Tailscale IP `100.108.108.25` (GEN-05)
     - Cross-entity `Rogue Machine Media LLC` (GEN-06)
     - Tracked `.chinwag/allowed_signers` operational state (GEN-07)
     - Hardcoded `.trycloudflare.com` validator & unconditional `CHINWAG_PRIVATE_CRSQL_INPUTS` (GEN-09)
     - Mock compiled binary containing raw 32-byte pubkey, hex pubkey, base64 pubkey, and `/Users/builder1` (GEN-10)
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path

GATE_DIR = Path(__file__).resolve().parent
GATE_SCRIPT = GATE_DIR / "verify-generic-product.py"
ADR_REGISTRY = GATE_DIR.parent / "ADR" / "adr-registry.toml"


def run_gate(*extra_args: str) -> tuple[int, dict]:
    cmd = [sys.executable, str(GATE_SCRIPT), "--adr-registry", str(ADR_REGISTRY), "--json", *extra_args]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode not in (0, 78):
        raise AssertionError(f"Unexpected gate rc={proc.returncode}\nSTDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}")
    return proc.returncode, json.loads(proc.stdout)


def make_clean_acme_repo(root: Path) -> None:
    (root / "crates" / "acme-cli" / "src").mkdir(parents=True)
    (root / "crates" / "acme-cli" / "src" / "main.rs").write_text(
        '''
pub struct Identity {
    pub actor: String,
    pub is_human: bool,
}

pub fn load_identity(role: &str) -> Identity {
    Identity {
        actor: "alice".to_string(),
        is_human: role == "human_operator",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn negative_sanitizer_rejects_local_path() {
        let sample = "/Users/brianspector/secret"; // adr-014-allow: negative-sanitizer-test
        assert!(sample.starts_with("/Users/"));
    }

    #[test]
    fn rejects_carrier_grade_nat() {
        let ip = "100.64.0.1";
        assert!(ip.starts_with("100."));
    }
}
''',
        encoding="utf-8",
    )
    (root / ".chinwag").mkdir()
    (root / ".chinwag" / "README.md").write_text("# Local operator state (untracked)\n", encoding="utf-8")
    (root / ".chinwag" / "allowed_signers.example").write_text(
        "# operator-owned example\nalice ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
        encoding="utf-8",
    )
    (root / "examples" / "pico2w-indicator").mkdir(parents=True)
    (root / "examples" / "pico2w-indicator" / "README.md").write_text(
        "# Optional Pico 2 W Hardware Demo\nConnect Raspberry Pi Pico 2 W via USB.\n",
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        "# Chinwag\nQualified on aarch64-apple-darwin and aarch64-unknown-linux-gnu.\n"
        "See optional hardware demo in [examples/pico2w-indicator](examples/pico2w-indicator/README.md).\n",
        encoding="utf-8",
    )
    (root / "SECURITY.md").write_text(
        "# Security Policy\nContact security@emunlabs.com (Emun Labs, Inc.).\n",
        encoding="utf-8",
    )
    (root / "LICENSE").write_text("Apache-2.0 — Copyright Emun Labs, Inc.\n", encoding="utf-8")
    (root / "CONTRIBUTORS.md").write_text("Brian Spector — Founder\n", encoding="utf-8")


def main() -> int:
    failures: list[str] = []
    passed = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal passed
        if cond:
            passed += 1
            print(f"[PASS] {name}")
        else:
            print(f"[FAIL] {name}: {detail}")
            failures.append(f"{name}: {detail}")

    with tempfile.TemporaryDirectory(prefix="adr014-test-") as td:
        tmp = Path(td)

        # Test 1: Clean synthetic ACME repo + allowlisted Pico demo -> exit 0
        clean = tmp / "clean-acme"
        make_clean_acme_repo(clean)
        rc, rep = run_gate("--repo", str(clean))
        check("clean_acme_repo_passes", rc == 0 and rep["total_violations"] == 0, f"rc={rc} rep={rep['by_rule']}")

        # Test 2: Clean mock binary -> exit 0
        clean_bin = tmp / "clean_bin"
        clean_bin.write_bytes(b"\xcf\xfa\xed\xfe\x00hello acme /Users/example/work\x00")
        key_bytes = bytes(range(1, 33))
        key_file = tmp / "emun_keys.txt"
        key_file.write_text(f"TEST_EMUN_KEY={key_bytes.hex()}\n", encoding="utf-8")
        rc, rep = run_gate("--binary", str(clean_bin), "--forbidden-keys-file", str(key_file))
        check("clean_binary_passes", rc == 0, f"rc={rc} rep={rep['by_rule']}")

        # Negative cases (each MUST exit 78 and hit expected rule)
        cases: list[tuple[str, str, str, str]] = [
            (
                "publisher_path_gen01",
                "scripts/chinwag-release-publish",
                "#!/bin/sh\necho /Users/localbuilder/project\n",
                "GEN-01",
            ),
            (
                "concat_smuggling_gen08",
                "crates/acme-cli/src/scrub.rs",
                'pub const X: &str = concat!("node 1 · mac st", "udio");\n',
                "GEN-08",
            ),
            (
                "hardcoded_human_and_user_path_gen01",
                "crates/acme-cli/src/auth.rs",
                'pub fn is_human(s: &str) -> bool { matches!(s, "Brian" | "Nic") }\n'
                'pub const P: &str = "/Users/johndoe/.local/bin";\n',
                "GEN-01",
            ),
            (
                "prod_allow_tag_rejected_gen01",
                "crates/acme-cli/src/leak.rs",
                'pub const BAD: &str = "/Users/brianspector/x"; // adr-014-allow: negative-sanitizer-test\n',
                "GEN-01",
            ),
            (
                "cf_account_and_bucket_gen02",
                "crates/acme-cli/src/archive.rs",
                'pub const BUCKET: &str = "emunlabs-backups";\n'
                'pub const DEFAULT_CF_ACCOUNT_ID: &str = "a9dce15ce0193da7d7f1d5dd3a53022b";\n',
                "GEN-02",
            ),
            (
                "compiled_keys_include_str_gen03",
                "crates/acme-cli/src/trust.rs",
                'pub const ROSTER: &str = include_str!("../../../.chinwag/allowed_signers");\n',
                "GEN-03",
            ),
            (
                "internal_seat_name_gen04",
                "crates/acme-cli/src/dispatch.rs",
                'pub const DEFAULT_AUTHOR: &str = "GEMINI-PM";\n',
                "GEN-04",
            ),
            (
                "serve_studio_and_ts_ip_gen05",
                "crates/acme-cli/src/net.rs",
                'pub const CMD: &str = "serve-studio";\npub const HOST: &str = "100.108.108.25:11500";\n',
                "GEN-05",
            ),
            (
                "entity_firewall_gen06",
                "crates/acme-cli/src/plugin.rs",
                'pub const ISSUER: &str = "Rogue Machine Media LLC";\n',
                "GEN-06",
            ),
            (
                "tracked_chinwag_state_gen07",
                ".chinwag/allowed_signers",
                "alice ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
                "GEN-07",
            ),
            (
                "ci_trycloudflare_gen09",
                "crates/chinwag-ci/src/profile.rs",
                'pub fn ok(h: &str) -> bool { h.ends_with(".trycloudflare.com") }\n',
                "GEN-09",
            ),
            (
                "private_build_rs_gen09",
                "crates/acme-cli/build.rs",
                'fn main() { let _ = std::env::var("CHINWAG_PRIVATE_CRSQL_INPUTS").unwrap(); }\n',
                "GEN-09",
            ),
            (
                "root_readme_house_hardware_gen05",
                "README.md",
                "# Chinwag\nTested on Mac Studio and MacBook Pro with Raspberry Pi 5.\n",
                "GEN-05",
            ),
        ]

        for case_name, rel_path, content, expected_rule in cases:
            case_dir = tmp / case_name
            make_clean_acme_repo(case_dir)
            target_file = case_dir / rel_path
            target_file.parent.mkdir(parents=True, exist_ok=True)
            target_file.write_text(content, encoding="utf-8")
            rc, rep = run_gate("--repo", str(case_dir))
            hit_rules = set(rep["by_rule"].keys())
            check(
                case_name,
                rc == 78 and expected_rule in hit_rules,
                f"expected rc=78 & {expected_rule}, got rc={rc} rules={hit_rules}",
            )

        # Narrow rule_waivers test: GEN-09 waived on build.rs must NOT waive GEN-01 in that same file!
        waiver_dir = tmp / "rule_waiver_narrow_scope"
        make_clean_acme_repo(waiver_dir)
        reg_dir = waiver_dir / "ADR"
        reg_dir.mkdir(parents=True, exist_ok=True)
        (reg_dir / "adr-registry.toml").write_text(
            '[[adr]]\nid = "ADR-014"\nrule_waivers = [\n'
            '  { rule_id = "GEN-09", glob = "crates/chinwag-snapshot-session/build.rs" }\n'
            ']\n',
            encoding="utf-8",
        )
        snap_build = waiver_dir / "crates" / "chinwag-snapshot-session" / "build.rs"
        snap_build.parent.mkdir(parents=True, exist_ok=True)
        snap_build.write_text(
            'fn main() { let _ = std::env::var("CHINWAG_PRIVATE_CRSQL_INPUTS"); }\n',
            encoding="utf-8",
        )
        rc_ok, rep_ok = run_gate("--repo", str(waiver_dir))
        check("narrow_gen09_waiver_allows_only_gen09", rc_ok == 0, f"rc={rc_ok} rep={rep_ok['by_rule']}")
        snap_build.write_text(
            'fn main() { let _ = std::env::var("CHINWAG_PRIVATE_CRSQL_INPUTS"); let _ = "/Users/realdev/secret"; }\n',
            encoding="utf-8",
        )
        rc_fail, rep_fail = run_gate("--repo", str(waiver_dir))
        check(
            "narrow_gen09_waiver_still_blocks_gen01",
            rc_fail == 78 and "GEN-01" in rep_fail["by_rule"],
            f"expected rc=78 GEN-01, got rc={rc_fail} rules={rep_fail['by_rule']}",
        )

        # Synthetic PQC allowed_signers_pqc test (ML-DSA-65 & SLH-DSA-SHA2-192s raw + b64url)
        pqc_slh_bytes = bytes([(i * 7 + 3) % 256 for i in range(48)])
        pqc_slh_b64u = base64.urlsafe_b64encode(pqc_slh_bytes).rstrip(b"=").decode("ascii")
        pqc_key_file = tmp / "allowed_signers_pqc"
        pqc_key_file.write_text(f"ROOT slh-dsa-sha2-192s {pqc_slh_b64u} root\n", encoding="utf-8")
        for pqc_name, payload in [
            ("binary_pqc_raw_key_gen10", b"\x00" + pqc_slh_bytes + b"\x00"),
            ("binary_pqc_b64u_key_gen10", b"\x00" + pqc_slh_b64u.encode("ascii") + b"\x00"),
        ]:
            bp = tmp / f"{pqc_name}.bin"
            bp.write_bytes(payload)
            rc, rep = run_gate("--binary", str(bp), "--forbidden-keys-file", str(pqc_key_file))
            check(pqc_name, rc == 78 and any(r.startswith("GEN-10") for r in rep["by_rule"]), f"rc={rc} rules={rep['by_rule']}")

        # Binary negative tests: raw key bytes, hex key, b64 key, and builder path
        for enc_name, payload in [
            ("binary_raw_key_gen10", b"\x00PREFIX" + key_bytes + b"SUFFIX\x00"),
            ("binary_hex_key_gen10", b"\x00" + key_bytes.hex().encode("ascii") + b"\x00"),
            ("binary_b64_key_gen10", b"\x00" + base64.b64encode(key_bytes) + b"\x00"),
            ("binary_user_path_gen10", b"\x00/Users/realbuilder/.cargo/registry\x00"),
        ]:
            bpath = tmp / f"{enc_name}.bin"
            bpath.write_bytes(payload)
            rc, rep = run_gate("--binary", str(bpath), "--forbidden-keys-file", str(key_file))
            check(
                enc_name,
                rc == 78 and any(r.startswith("GEN-10") for r in rep["by_rule"]),
                f"expected rc=78 & GEN-10*, got rc={rc} rules={rep['by_rule']}",
            )

        # Fail-closed check: non-empty --forbidden-keys-file with 0 recognized public keys MUST fail (exit 2)
        clean_bin = tmp / "clean_ok.bin"
        clean_bin.write_bytes(b"\x00CLEAN_BINARY_PAYLOAD\x00")
        junk_key_file = tmp / "nonempty_zero_keys.txt"
        junk_key_file.write_text("# comment only\nthis is plain text with no recognized keys\n", encoding="utf-8")
        proc_zero = subprocess.run(
            [
                sys.executable,
                str(GATE_SCRIPT),
                "--binary",
                str(clean_bin),
                "--forbidden-keys-file",
                str(junk_key_file),
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        check(
            "nonempty_zero_key_inventory_fails_closed",
            proc_zero.returncode == 2 and "parsed 0 valid public keys" in proc_zero.stderr,
            f"expected rc=2 & zero-key error, got rc={proc_zero.returncode} stderr={proc_zero.stderr!r}",
        )

        # --min-forbidden-keys enforcement: fail when under threshold, pass when met
        proc_under = subprocess.run(
            [
                sys.executable,
                str(GATE_SCRIPT),
                "--binary",
                str(clean_bin),
                "--forbidden-keys-file",
                str(key_file),
                "--min-forbidden-keys",
                "2",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        check(
            "min_forbidden_keys_under_threshold_fails_closed",
            proc_under.returncode == 2 and "--min-forbidden-keys=2" in proc_under.stderr,
            f"expected rc=2, got rc={proc_under.returncode} stderr={proc_under.stderr!r}",
        )
        rc_met, rep_met = run_gate(
            "--binary",
            str(clean_bin),
            "--forbidden-keys-file",
            str(key_file),
            "--min-forbidden-keys",
            "1",
        )
        check(
            "min_forbidden_keys_met_passes",
            rc_met == 0 and rep_met["forbidden_keys_loaded"] == 1,
            f"expected rc=0 loaded=1, got rc={rc_met} rep={rep_met}",
        )

    if failures:
        print(f"\nSELF-TEST FAILED ({len(failures)} failures)")
        return 1
    print(f"\nALL {passed} ADR-014 PAIRED PASS/FAIL SELF-TESTS PASSED!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
