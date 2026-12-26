#!/usr/bin/env python3
"""
ADR-014 Blocking Product-Generality Enforcement Gate (`INV-CUSTOMER-ZERO-PRODUCT-01`).

Scans public customer product repositories, tracked `.chinwag/` state, and compiled
release binaries to guarantee ZERO Emun Labs / founder house-hardcoding, ZERO compiled
tenant public keys, ZERO `concat!()` smuggling, and ZERO unremapped `/Users/<builder>`
paths ship in customer releases.

Exit codes:
  0  - PASS (zero violations)
  78 - EX_CONFIG FAIL (one or more ADR-014 product-generality violations found)
  2  - USAGE / IO ERROR
"""

from __future__ import annotations

import argparse
import base64
import binascii
import fnmatch
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Sequence

try:
    import tomllib  # Python 3.11+
except ImportError as exc:  # pragma: no cover
    sys.stderr.write(f"ERROR: Python 3.11+ with tomllib is required: {exc}\n")
    sys.exit(2)


EXIT_PASS = 0
EXIT_VIOLATION = 78
EXIT_ERROR = 2

SKIP_DIRS = {
    ".git",
    ".jj",
    "target",
    "node_modules",
    "dist",
    ".nuxt",
    ".output",
    "__pycache__",
    ".venv",
    "venv",
    ".wrangler",
}

TEXT_EXTENSIONS = {
    ".rs",
    ".toml",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".md",
    ".mdx",
    ".yml",
    ".yaml",
    ".json",
    ".jsonc",
    ".sql",
    ".txt",
    ".env",
    ".example",
    ".cfg",
    ".ini",
    ".html",
    ".css",
    ".vue",
    ".nix",
    ".dockerfile",
}

DEFAULT_ALLOWLIST_GLOBS = (
    "examples/pico*/**",
    "examples/permission-to-act/**",
    "examples/everyones-here/**",
    "examples/field-receipts/**",
    "ADR/ADR-014-*.md",
    "ADR/adr-registry.toml",
    "scripts/verify-generic-product.py",
    "scripts/test-verify-generic-product.py",
    "scripts/verify-docs-zero-leak.py",
    "LICENSE*",
    "CONTRIBUTORS.md",
)

ALLOWED_PLACEHOLDER_USERS = {
    "example",
    "alice",
    "bob",
    "priya",
    "user",
    "you",
    "your-user",
    "username",
    "dev",
    "operator",
    "runner",
    "ci",
    "acme",
    "globex",
    "builder",
}

ALLOWED_TRACKED_CHINWAG_EXACT = {
    ".chinwag/README.md",
    ".chinwag/allowed_signers.example",
    ".chinwag/.gitkeep",
}

ALLOWED_TRACKED_CHINWAG_PREFIXES = (
    ".chinwag/templates/",
    ".chinwag/regressions/",
)

FORBIDDEN_BINARIES_DEFAULT = ("p0-task-publish",)


@dataclass
class Violation:
    rule_id: str
    severity: str
    target: str
    line: int
    match: str
    message: str


def match_glob(rel_path: str, pattern: str) -> bool:
    """Match a POSIX relative path against a glob pattern supporting `**`."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    pat = pattern.replace("\\", "/").lstrip("./")
    if pat.endswith("/**"):
        prefix = pat[:-3]
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    if "/**/" in pat:
        head, tail = pat.split("/**/", 1)
        if (norm.startswith(head + "/") or head == "") and (
            fnmatch.fnmatch(norm, "*" + tail) or match_glob(norm.split("/", 1)[-1], tail)
        ):
            return True
    if fnmatch.fnmatch(norm, pat):
        return True
    # Also handle root-level basename match when pattern has no slash
    if "/" not in pat and "/" not in norm and fnmatch.fnmatch(norm, pat):
        return True
    return False


def is_allowlisted(rel_path: str, allowlist_globs: Sequence[str]) -> bool:
    return any(match_glob(rel_path, pat) for pat in allowlist_globs)


def is_test_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    parts = norm.split("/")
    base = parts[-1]
    if "tests" in parts or "__tests__" in parts or "fixtures" in parts:
        return True
    if base.endswith(("_test.rs", "_tests.rs", ".test.ts", ".test.js", ".spec.ts", ".spec.js")):
        return True
    if base.startswith("test_") or base.startswith("test-"):
        return True
    return False


def is_text_file(path: Path) -> bool:
    if path.name in {"Cargo.lock", "chinwag-release-publish", "Dockerfile", "Makefile", "Justfile", "Procfile", "allowed_signers", "allowed_signers_pqc"}:
        return True
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    return False


def split_rust_test_line_cut(lines: Sequence[str]) -> int | None:
    """Find first `#[cfg(test)]` module boundary in a Rust file (conservative heuristic)."""
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#[cfg(test)]"):
            # Confirm mod tests follows within 3 lines
            lookahead = "\n".join(lines[idx - 1 : min(len(lines), idx + 3)])
            if "mod " in lookahead:
                return idx
    return None


def deobfuscate_concats(content: str, ext: str) -> list[tuple[int, str]]:
    """
    Reconstruct concatenated string literals so `concat!("bri","an")` or `"mac st" + "udio"`
    cannot evade static scanning. Returns `(line_number, reconstructed_string)`.
    """
    results: list[tuple[int, str]] = []

    if ext == ".rs":
        # Match Rust concat!( ... ) possibly spanning multiple lines
        concat_re = re.compile(r"concat!\s*\((.*?)\)", re.DOTALL)
        str_lit_re = re.compile(r'"((?:[^"\\]|\\.)*)"')
        for m in concat_re.finditer(content):
            parts = str_lit_re.findall(m.group(1))
            if len(parts) >= 2:
                joined = "".join(parts)
                line_no = content.count("\n", 0, m.start()) + 1
                results.append((line_no, joined))
    elif ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py"}:
        # Match `"foo" + "bar"` or `'foo' + 'bar'`
        js_concat_re = re.compile(
            r"""(?:["']([^"'\n\\]{1,80})["']\s*\+\s*){1,}["']([^"'\n\\]{1,80})["']"""
        )
        lit_re = re.compile(r"""["']([^"'\n\\]{1,80})["']""")
        for m in js_concat_re.finditer(content):
            parts = lit_re.findall(m.group(0))
            if len(parts) >= 2:
                joined = "".join(parts)
                line_no = content.count("\n", 0, m.start()) + 1
                results.append((line_no, joined))

    return results


# Built-in structural rule set (GEN-01..GEN-09)
STRUCTURAL_RULES: list[tuple[str, str, re.Pattern[str], str, str]] = [
    # (rule_id, scope_mode, compiled_regex, message, severity)
    # scope_mode: "all" | "prod_and_docs" | "root_docs" | "ci_prod" | "build_rs" | "sql_or_rust"
    (
        "GEN-01",
        "all",
        re.compile(
            r"(?:\bbrianspector\b|\bspector-in-london\b|\bspector-fleet\b|"
            r"\bnicolas-macbook-pro\b|\bNicola\s+(?:\(Nic\)\s+)?Spector\b|"
            r"\bactor-brian\b|\bactor-nic\b|cal\.com/brianspector|"
            r"\bRobert\s+R?\.?\s*Khan\b)",
            re.IGNORECASE,
        ),
        "Founder or personal identity literal in customer surface",
        "P0",
    ),
    (
        "GEN-01",
        "prod_and_docs",
        re.compile(
            r"""(?:matches!\s*\([^;]*["'](?:Brian|Nic|Nicola)["']|"""
            r"""\b(?:seat|actor|name|sender)\s*==\s*["'](?:Brian|Nic|Nicola)["']|"""
            r"""\bBrian\s+Spector\b)""",
        ),
        "Hardcoded founder name check or personal attribution in product code/docs",
        "P0",
    ),
    (
        "GEN-02",
        "all",
        re.compile(
            r"(?:a9dce15ce0193da7d7f1d5dd3a53022b|emunlabs-backups|"
            r"chinwag-coordinator-history|PVT_kwDOFJPsXM4BrFUV|PVT_kwDOChinwag1|"
            r"\b1431177977\b|\b2736922\b|b1745094d9cb9014361fca30c7de3535c140dd20|"
            r"\b(?:C0AERHZ1XB4|C0C93BV4Q8Z|C0C8S2WDRHB|C0C9VRFBFKJ|C0C954LTM7W)\b|"
            r"spector-[a-z0-9-]+@agentmail\.to|@mail\.grokbot\.com)"
        ),
        "Hardcoded Emun cloud account, bucket, GitHub project/UID, commit, Slack channel, or AgentMail literal",
        "P0",
    ),
    (
        "GEN-02",
        "prod_and_docs",
        re.compile(r"""\bconst\s+DEFAULT_[A-Z0-9_]*ACCOUNT[A-Z0-9_]*\s*:\s*&str\s*=\s*"[0-9a-f]{32}" """.strip()),
        "Hardcoded 32-hex default Cloudflare account ID constant",
        "P0",
    ),
    (
        "GEN-03",
        "prod_and_docs",
        re.compile(
            r"(?:\bCANONICAL_SEAT_PUBKEYS\b|\bGROKBOT_MGMT_ROSTER\b|\bPRIVATE_LOCKED_SEATS\b|"
            r"\bALLOWED_RELEASE_SIGNERS\b|\bcanonical_seat_pubkeys\b|\bis_canonical_chwg_ticket_id\b|"
            r"""include_str!\s*\([^)]*allowed_signers[^)]*\)"""
            r")"
        ),
        "Compiled tenant public-key table, static org roster, or include_str! signer registry",
        "P0",
    ),
    (
        "GEN-04",
        "prod_and_docs",
        re.compile(
            r"(?:\b(?:GEMINI-PM|WORKHORSE|INFRAJR|ALISTAIR|AUSDRA|EAGLE-EYE|HOUSEKEEPING|"
            r"H-SWARM|GAMEDEV|DECLARATION|EPHEMERAL-DEV|EPHEMERAL-QA|EPHEMERAL-ANALYST|"
            r"EPHEMERAL-SDR|EPHEMERAL-SUPPORT)\b|"
            r"""\b(?:seat|key\.seat)\s*[!=]=\s*"(?:INFRAJR|WORKHORSE|GEMINI-PM|FREQUENCY|FLINT|ALISTAIR|ARCHITECT|PATENT)" """.strip()
            + r"|\u25a0\s+[A-Z][A-Z0-9_-]{1,})"
        ),
        "Hardcoded Emun internal fleet seat name or sigil in product code or public docs",
        "P0",
    ),
    (
        "GEN-05",
        "all",
        re.compile(
            r"(?:\bserve-studio\b|\bserve_studio\b|\bOwnerKind::Studio\b|\bStudioConfiguration\b|"
            r"Node\s*[123]\s*\u00b7|2\s+VMs\s+Mac\s+Studio|\bstudio-slot-|\bmbp-slot-|"
            r"--sync-node2|origin/review/workhorse-|fleet-skills/agents|delivery-planner/data|"
            r"paperclip-pilot|paperclip-wiki|chinwag-main-deploy-supervisor|"
            r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b|"
            r":(?:11500|8888|4320|3110)\b)"
        ),
        "Hardcoded Emun house topology, hardware role name, Tailscale IP, private port, or local workspace path",
        "P0",
    ),
    (
        "GEN-06",
        "all",
        re.compile(
            r"(?:Rogue\s+Machine\s+Media|\bLag\s+Lords\b|\bCaptionizm\b|laglords\.tv|"
            r"\bchinwag\.tv\b|com\.emunlabs\.breakroom|\baxel-0001\b|\brando-0002\b|"
            r"\b(?:dreybits|dreywallet|squirrelsystems)\b)",
            re.IGNORECASE,
        ),
        "Cross-entity or non-Chinwag brand firewall violation (Rogue Machine Media / Break Room / personal entity list)",
        "P0",
    ),
    (
        "GEN-09",
        "ci_prod",
        re.compile(r"trycloudflare\.com"),
        "Hardcoded Cloudflare tunnel domain restriction in chinwag-ci URL validator",
        "P0",
    ),
    (
        "GEN-09",
        "build_rs",
        re.compile(r"CHINWAG_PRIVATE_CRSQL_INPUTS"),
        "Unconditional out-of-tree private archive dependency in build.rs",
        "P0",
    ),
    (
        "GEN-09",
        "sql_or_rust",
        re.compile(r"""DEFAULT\s+'(?:spector-fleet|GEMINI-PM|emunlabs/chinwag)'"""),
        "Tenant-specific SQLite DEFAULT clause in product schema",
        "P0",
    ),
]

USERS_PATH_RE = re.compile(r"/Users/([A-Za-z0-9._-]+)")
ROOT_DOC_HARDWARE_RE = re.compile(r"\b(?:Mac\s+Studio|MacBook\s+Pro)\b")
README_PI_PICO_RE = re.compile(r"\b(?:Raspberry\s+Pi(?:\s+5)?|Pico\s*2?\s*W?)\b")

# Binary scanner default house markers (plain ASCII bytes)
BINARY_HOUSE_MARKERS: list[tuple[str, bytes]] = [
    ("GEN-01", b"brianspector"),
    ("GEN-01", b"spector-in-london"),
    ("GEN-01", b"spector-fleet"),
    ("GEN-01", b"nicolas-macbook-pro"),
    ("GEN-01", b"Brian Spector"),
    ("GEN-02", b"a9dce15ce0193da7d7f1d5dd3a53022b"),
    ("GEN-02", b"emunlabs-backups"),
    ("GEN-02", b"chinwag-coordinator-history"),
    ("GEN-02", b"PVT_kwDOFJPsXM4BrFUV"),
    ("GEN-02", b"C0AERHZ1XB4"),
    ("GEN-02", b"spector-eng@agentmail.to"),
    ("GEN-02", b"b1745094d9cb9014361fca30c7de3535c140dd20"),
    ("GEN-03", b"CANONICAL_SEAT_PUBKEYS"),
    ("GEN-05", b"100.108.108.25"),
    ("GEN-05", b"100.89.25.127"),
    ("GEN-05", b"100.66.156.76"),
    ("GEN-05", b"serve-studio"),
    ("GEN-05", b"fleet-skills/agents"),
    ("GEN-06", b"Rogue Machine Media LLC"),
    ("GEN-06", b"cal.com/brianspector-emunlabs"),
]


def load_adr_registry(path: Path) -> tuple[list[dict], list[str]]:
    """Parse ADR/adr-registry.toml and extract [[adr]] records and allowlist globs."""
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except Exception as exc:
        raise RuntimeError(f"Failed to parse ADR registry {path}: {exc}") from exc

    adrs = data.get("adr", [])
    if not isinstance(adrs, list):
        raise RuntimeError(f"Invalid ADR registry format in {path}: expected [[adr]] list")

    allowlist: list[str] = list(DEFAULT_ALLOWLIST_GLOBS)
    for entry in adrs:
        for pat in entry.get("allowlist_globs", []) or []:
            if pat not in allowlist:
                allowlist.append(pat)
    return adrs, allowlist


def collect_repo_files(repo: Path) -> list[Path]:
    files: list[Path] = []
    for root, dirs, filenames in os.walk(repo):
        dirs[:] = [d for d in sorted(dirs) if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = Path(root) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            files.append(fpath)
    return files


def scan_tracked_chinwag_state(repo: Path, violations: list[Violation]) -> None:
    """GEN-07: Fail if tracked `.chinwag/` paths include Emun operational state."""
    git_dir = repo / ".git"
    tracked: list[str] = []
    if git_dir.exists():
        proc = subprocess.run(
            ["git", "-C", str(repo), "ls-files", ".chinwag"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            tracked = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    else:
        chinwag_dir = repo / ".chinwag"
        if chinwag_dir.is_dir():
            for p in sorted(chinwag_dir.rglob("*")):
                if p.is_file():
                    tracked.append(p.relative_to(repo).as_posix())

    for rel in tracked:
        if rel in ALLOWED_TRACKED_CHINWAG_EXACT:
            continue
        if any(rel.startswith(pref) for pref in ALLOWED_TRACKED_CHINWAG_PREFIXES):
            continue
        violations.append(
            Violation(
                rule_id="GEN-07",
                severity="P0",
                target=rel,
                line=0,
                match=rel,
                message="Forbidden operational .chinwag/ artifact tracked in customer repository",
            )
        )


def scan_forbidden_binaries(repo: Path, forbidden_bins: Sequence[str], violations: list[Violation]) -> None:
    """Reject forbidden internal helper binaries auto-built under src/bin/."""
    for bin_name in forbidden_bins:
        for p in sorted(repo.rglob(f"{bin_name}.rs")):
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            rel = p.relative_to(repo).as_posix()
            violations.append(
                Violation(
                    rule_id="ADR-014-BIN",
                    severity="P1",
                    target=rel,
                    line=0,
                    match=bin_name,
                    message=f"Forbidden internal binary '{bin_name}' present in customer workspace",
                )
            )


def scan_source_repo(
    repo: Path,
    adrs: Sequence[dict],
    allowlist_globs: Sequence[str],
    strict_tests: bool,
    violations: list[Violation],
) -> int:
    """Scan all text files in `repo` for ADR-014 + GEN-01..GEN-09 violations. Returns files scanned."""
    scan_tracked_chinwag_state(repo, violations)

    forbidden_bins: list[str] = list(FORBIDDEN_BINARIES_DEFAULT)
    compiled_adr_patterns: list[tuple[str, re.Pattern[str], list[str]]] = []
    rule_waivers: list[tuple[str, str]] = []
    for entry in adrs:
        adr_id = str(entry.get("id", "ADR"))
        scope_globs = list(entry.get("scope_globs", []) or ["**"])
        for fb in entry.get("forbidden_binaries", []) or []:
            if fb not in forbidden_bins:
                forbidden_bins.append(fb)
        for pat_str in entry.get("forbidden_code_patterns", []) or []:
            try:
                compiled_adr_patterns.append((adr_id, re.compile(pat_str), scope_globs))
            except re.error as exc:
                raise RuntimeError(f"Invalid regex '{pat_str}' in {adr_id}: {exc}") from exc
        for rw in entry.get("rule_waivers", []) or []:
            if isinstance(rw, dict) and rw.get("rule_id") and rw.get("glob"):
                rule_waivers.append((str(rw["rule_id"]), str(rw["glob"])))

    scan_forbidden_binaries(repo, forbidden_bins, violations)

    files_scanned = 0
    for fpath in collect_repo_files(repo):
        rel = fpath.relative_to(repo).as_posix()
        if is_allowlisted(rel, allowlist_globs):
            continue
        if not is_text_file(fpath):
            continue
        # Skip raw tracked .chinwag operational files already flagged by GEN-07 unless template/regression
        if rel.startswith(".chinwag/") and rel not in ALLOWED_TRACKED_CHINWAG_EXACT and not any(
            rel.startswith(p) for p in ALLOWED_TRACKED_CHINWAG_PREFIXES
        ):
            continue

        try:
            raw_bytes = fpath.read_bytes()
            if b"\x00" in raw_bytes[:4096]:
                continue
            content = raw_bytes.decode("utf-8", errors="replace")
        except OSError:
            continue

        files_scanned += 1
        lines = content.splitlines()
        ext = fpath.suffix.lower()
        file_is_test = is_test_path(rel)
        rust_test_cut = split_rust_test_line_cut(lines) if ext == ".rs" else None
        is_root_doc = rel in {"README.md", "SECURITY.md"} or fnmatch.fnmatch(rel, "RELEASE-NOTES*.md")
        is_ci_prod = (
            rel.startswith("crates/chinwag-ci/src/")
            or rel.startswith("src/")
            and repo.name == "chinwag-ci"
        ) and not file_is_test
        is_build_rs = fpath.name == "build.rs"
        is_security_md = rel == "SECURITY.md"

        def in_test_section(line_no: int) -> bool:
            if strict_tests:
                return False
            if file_is_test:
                return True
            if rust_test_cut is not None and line_no >= rust_test_cut:
                return True
            return False

        # 1. Line-by-line structural & ADR registry scan
        for line_no, line in enumerate(lines, start=1):
            is_allowed_sanitizer = "adr-014-allow: negative-sanitizer-test" in line and (
                file_is_test or (rust_test_cut is not None and line_no >= rust_test_cut)
            )
            if is_allowed_sanitizer:
                continue

            # 1a. `/Users/<name>` check (GEN-01)
            for um in USERS_PATH_RE.finditer(line):
                uname = um.group(1)
                if uname.lower() not in ALLOWED_PLACEHOLDER_USERS:
                    violations.append(
                        Violation(
                            rule_id="GEN-01",
                            severity="P0",
                            target=rel,
                            line=line_no,
                            match=um.group(0),
                            message=f"Personal local user path '/Users/{uname}' hardcoded in customer surface",
                        )
                    )

            # 1b. Root docs hardware qualification check (Rule E / GEN-05)
            if is_root_doc:
                hm = ROOT_DOC_HARDWARE_RE.search(line)
                if hm:
                    violations.append(
                        Violation(
                            rule_id="GEN-05",
                            severity="P2",
                            target=rel,
                            line=line_no,
                            match=hm.group(0),
                            message="House hardware name in root release/README/SECURITY doc (qualify by OS/arch triple instead)",
                        )
                    )
                if rel == "README.md":
                    pm = README_PI_PICO_RE.search(line)
                    if pm and "examples/" not in line:
                        violations.append(
                            Violation(
                                rule_id="GEN-05",
                                severity="P2",
                                target=rel,
                                line=line_no,
                                match=pm.group(0),
                                message="Raspberry Pi / Pico mentioned in root README outside an explicit examples/ link",
                            )
                        )

            # 1c. Built-in structural rules GEN-01..GEN-09
            for rule_id, scope_mode, regex, msg, sev in STRUCTURAL_RULES:
                if scope_mode == "prod_and_docs" and in_test_section(line_no):
                    continue
                if scope_mode == "ci_prod" and not is_ci_prod:
                    continue
                if scope_mode == "build_rs" and not is_build_rs:
                    continue
                if scope_mode == "sql_or_rust" and ext not in {".rs", ".sql"}:
                    continue

                m = regex.search(line)
                if not m:
                    continue

                # Allow explicit carrier-grade-nat rejection unit test
                if rule_id == "GEN-05" and in_test_section(line_no) and "100." in m.group(0):
                    window = "\n".join(lines[max(0, line_no - 15) : line_no])
                    if "rejects_carrier_grade_nat" in window:
                        continue
                # Allow legal security disclosure attribution in SECURITY.md if matched only on Brian Spector
                if is_security_md and rule_id == "GEN-01" and m.group(0).lower() == "brian spector":
                    continue
                # Allow `build.rs` gated behind CARGO_FEATURE_
                if rule_id == "GEN-09" and is_build_rs and "CARGO_FEATURE_" in content:
                    continue
                # Honor narrow rule-scoped waivers (e.g. GEN-09 only on a single build.rs)
                # without exempting the file from GEN-01..08 or ADR rules.
                if any(
                    rw_rule == rule_id and is_allowlisted(rel, [rw_glob])
                    for rw_rule, rw_glob in rule_waivers
                ):
                    continue

                violations.append(
                    Violation(
                        rule_id=rule_id,
                        severity=sev,
                        target=rel,
                        line=line_no,
                        match=m.group(0)[:80],
                        message=msg,
                    )
                )

            # 1d. ADR registry forbidden_code_patterns check
            for adr_id, regex, scope_globs in compiled_adr_patterns:
                if not any(match_glob(rel, sg) for sg in scope_globs):
                    continue
                if in_test_section(line_no) and adr_id == "ADR-014":
                    # Still enforce the most critical tenant literals even in tests unless allow-tagged
                    pass
                m = regex.search(line)
                if m:
                    # Avoid double-reporting identical (target, line, match) already caught by structural rules
                    already = any(
                        v.target == rel and v.line == line_no and v.match == m.group(0)[:80]
                        for v in violations[-12:]
                    )
                    if not already:
                        violations.append(
                            Violation(
                                rule_id=adr_id,
                                severity="P0",
                                target=rel,
                                line=line_no,
                                match=m.group(0)[:80],
                                message=f"Matched forbidden_code_pattern from {adr_id} in adr-registry.toml",
                            )
                        )

        # 2. GEN-08: Anti-obfuscation concat!() / JS string-concat scan
        for line_no, joined in deobfuscate_concats(content, ext):
            line_text = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
            if "adr-014-allow: negative-sanitizer-test" in line_text and in_test_section(line_no):
                continue

            # Check reconstructed literal against GEN-01..06 + house tokens
            deobf_re = re.compile(
                r"(?:brianspector|spector-fleet|spector-in-london|nicolas-macbook-pro|"
                r"mac\s+studio|macbook\s+pro|\bbrian\b|\bnicola\b|emunlabs-backups|"
                r"a9dce15ce0193da7d7f1d5dd3a53022b|100\.108\.108\.25|100\.89\.25\.127|"
                r"100\.66\.156\.76|GEMINI-PM|WORKHORSE|INFRAJR|ALISTAIR|serve-studio|"
                r"Rogue\s+Machine\s+Media|fleet-skills)",
                re.IGNORECASE,
            )
            dm = deobf_re.search(joined)
            if dm:
                violations.append(
                    Violation(
                        rule_id="GEN-08",
                        severity="P0",
                        target=rel,
                        line=line_no,
                        match=f"concat -> {joined[:70]}",
                        message=f"Obfuscated string concatenation smuggles forbidden house literal '{dm.group(0)}'",
                    )
                )

    return files_scanned


def load_forbidden_keys(keys_path: Path) -> list[tuple[str, bytes]]:
    """
    Parse public keys from:
      - OpenSSH allowed_signers (`<principal> ssh-ed25519 <base64>`)
      - Rust `CANONICAL_SEAT_PUBKEYS` arrays (`("SEAT", [0x.., ...])` or 64-hex strings)
      - Plain hex (64+ hex chars) or base64 lines (`label:key` or `key`)
    Returns list of `(label, raw_key_bytes)`.
    """
    text = keys_path.read_text(encoding="utf-8", errors="replace")
    keys: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()

    # 1. OpenSSH ssh-ed25519 lines
    openssh_re = re.compile(r"^(\S+)\s+(?:namespaces=\"[^\"]*\"\s+)?ssh-ed25519\s+([A-Za-z0-9+/=]+)", re.MULTILINE)
    for m in openssh_re.finditer(text):
        label, b64 = m.group(1), m.group(2)
        try:
            blob = base64.b64decode(b64, validate=True)
            # OpenSSH ed25519 wire blob ends with 32-byte raw pubkey
            if len(blob) >= 32:
                raw = blob[-32:]
                if raw not in seen:
                    seen.add(raw)
                    keys.append((label, raw))
        except (binascii.Error, ValueError):
            continue

    # 1b. Companion PQC allowed_signers_pqc lines (`<principal> <ml-dsa-65|slh-dsa-sha2-192s> <unpadded-b64url>`)
    pqc_re = re.compile(
        r"^(\S+)\s+(ml-dsa-65|slh-dsa-sha2-192s)\s+([A-Za-z0-9_-]{40,})",
        re.MULTILINE,
    )
    for m in pqc_re.finditer(text):
        label, alg, b64u = m.group(1), m.group(2), m.group(3)
        pad = "=" * ((4 - (len(b64u) % 4)) % 4)
        try:
            raw = base64.urlsafe_b64decode(b64u + pad)
            if len(raw) >= 32 and raw not in seen:
                seen.add(raw)
                keys.append((f"{label}:{alg}", raw))
        except (binascii.Error, ValueError):
            continue

    # 2. Rust literal 32-byte arrays (`[0xaa, 0xbb, ...]` or decimal `[12, 34, ...]`)
    rust_arr_re = re.compile(
        r"""(?:["']([A-Z0-9_-]{2,40})["'][^\[\]]{0,60})?\[\s*((?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){31}(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,?)\s*\]""",
        re.DOTALL,
    )
    for m in rust_arr_re.finditer(text):
        label = m.group(1) or "rust-key-bytes"
        nums = [tok.strip() for tok in m.group(2).split(",") if tok.strip()]
        if len(nums) == 32:
            try:
                raw = bytes(int(n, 0) for n in nums)
                if raw not in seen and any(b != 0 for b in raw):
                    seen.add(raw)
                    keys.append((label, raw))
            except ValueError:
                continue

    # 3. Standalone 64-char hex keys (e.g. hex pubkeys in Rust or JSON manifests)
    hex64_re = re.compile(r"""(?:["']([A-Za-z0-9_.-]{2,40})["']\s*[:=,]\s*)?["']?([0-9a-fA-F]{64})["']?""")
    for m in hex64_re.finditer(text):
        label = m.group(1) or "hex-key"
        hex_str = m.group(2)
        # Skip obvious SHA-256 lines in comments if preceded by sha256
        start_ctx = text[max(0, m.start() - 24) : m.start()].lower()
        if "sha256" in start_ctx or "sha-256" in start_ctx or "digest" in start_ctx:
            continue
        try:
            raw = bytes.fromhex(hex_str)
            if raw not in seen:
                seen.add(raw)
                keys.append((label, raw))
        except ValueError:
            continue

    return keys


def scan_binary(
    binary_path: Path,
    forbidden_keys: Sequence[tuple[str, bytes]],
    violations: list[Violation],
) -> dict:
    """GEN-10: Scan compiled binary bytes for `/Users/<builder>`, house literals, and raw/hex/b64 keys."""
    data = binary_path.read_bytes()
    rel = str(binary_path)
    summary = {
        "path": rel,
        "size_bytes": len(data),
        "user_path_hits": 0,
        "house_marker_hits": {},
        "forbidden_key_hits": 0,
    }

    # 1. `/Users/<name>` raw byte scan
    user_re = re.compile(rb"/Users/([A-Za-z0-9._-]{2,48})")
    user_counts: dict[str, int] = {}
    for m in user_re.finditer(data):
        uname = m.group(1).decode("ascii", errors="replace")
        if uname.lower() in ALLOWED_PLACEHOLDER_USERS:
            continue
        user_counts[uname] = user_counts.get(uname, 0) + 1

    for uname, count in sorted(user_counts.items()):
        summary["user_path_hits"] += count
        violations.append(
            Violation(
                rule_id="GEN-10",
                severity="P0",
                target=rel,
                line=0,
                match=f"/Users/{uname} (x{count})",
                message=f"Unremapped builder path '/Users/{uname}' embedded {count} time(s) in compiled binary",
            )
        )

    # 2. ASCII house markers
    for rule_id, needle in BINARY_HOUSE_MARKERS:
        count = data.count(needle)
        if count > 0:
            needle_str = needle.decode("ascii", errors="replace")
            summary["house_marker_hits"][needle_str] = count
            violations.append(
                Violation(
                    rule_id=f"GEN-10/{rule_id}",
                    severity="P0",
                    target=rel,
                    line=0,
                    match=f"{needle_str} (x{count})",
                    message=f"Forbidden house literal '{needle_str}' embedded {count} time(s) in compiled binary",
                )
            )

    # 3. Raw bytes + lowercase/uppercase hex + standard/URL base64 public key scan
    matched_keys: list[str] = []
    for label, raw in forbidden_keys:
        hex_lower = raw.hex().encode("ascii")
        hex_upper = raw.hex().upper().encode("ascii")
        b64_std = base64.b64encode(raw)
        b64_nopad = b64_std.rstrip(b"=")
        b64_url = base64.urlsafe_b64encode(raw).rstrip(b"=")
        encodings = [
            ("raw", raw),
            ("hex-lower", hex_lower),
            ("hex-upper", hex_upper),
            ("b64-std", b64_nopad),
            ("b64-url", b64_url),
        ]
        found_forms = [form for form, pat in encodings if pat in data]
        if found_forms:
            summary["forbidden_key_hits"] += 1
            matched_keys.append(f"{label}[{'+'.join(found_forms)}]")

    if matched_keys:
        preview = ", ".join(matched_keys[:10])
        if len(matched_keys) > 10:
            preview += f", ... (+{len(matched_keys) - 10} more)"
        violations.append(
            Violation(
                rule_id="GEN-10/GEN-03",
                severity="P0",
                target=rel,
                line=0,
                match=preview,
                message=f"{len(matched_keys)} forbidden tenant public key(s) embedded in compiled binary bytes",
            )
        )

    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ADR-014 Customer-Zero Product Generality & Binary Hygiene Gate (exit 78 on violation)."
    )
    parser.add_argument(
        "--repo",
        action="append",
        default=[],
        help="Path to a customer product repository to scan (repeatable).",
    )
    parser.add_argument(
        "--adr-registry",
        type=Path,
        default=None,
        help="Path to ADR/adr-registry.toml (optional; defaults to <repo>/ADR/adr-registry.toml if present).",
    )
    parser.add_argument(
        "--binary",
        action="append",
        default=[],
        help="Path to a compiled release binary to byte-scan (repeatable).",
    )
    parser.add_argument(
        "--forbidden-keys-file",
        action="append",
        default=[],
        help="Path to external key list / allowed_signers / pubkey manifest to scan for in binaries (repeatable; fails closed if a file parses 0 valid keys).",
    )
    parser.add_argument(
        "--min-forbidden-keys",
        type=int,
        default=0,
        help="Fail closed (exit 2) if fewer than N deduplicated public keys are parsed from --forbidden-keys-file inputs.",
    )
    parser.add_argument(
        "--strict-tests",
        action="store_true",
        help="Also enforce prod-only seat/identity rules inside test modules.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout.",
    )
    parser.add_argument(
        "--max-display",
        type=int,
        default=50,
        help="Maximum violations to print in human text mode (default: 50).",
    )

    args = parser.parse_args(argv)
    if not args.repo and not args.binary:
        parser.error("Provide at least one --repo or --binary target.")
    if args.min_forbidden_keys < 0:
        parser.error("--min-forbidden-keys must be >= 0.")

    adrs: list[dict] = []
    allowlist_globs: list[str] = list(DEFAULT_ALLOWLIST_GLOBS)
    if args.adr_registry is not None:
        if not args.adr_registry.is_file():
            sys.stderr.write(f"ERROR: ADR registry not found: {args.adr_registry}\n")
            return EXIT_ERROR
        try:
            adrs, allowlist_globs = load_adr_registry(args.adr_registry)
        except RuntimeError as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return EXIT_ERROR

    forbidden_keys: list[tuple[str, bytes]] = []
    seen_forbidden_raw: set[bytes] = set()
    for kf in args.forbidden_keys_file:
        kp = Path(kf)
        if not kp.is_file():
            sys.stderr.write(f"ERROR: forbidden-keys-file not found: {kp}\n")
            return EXIT_ERROR
        loaded_from_file = load_forbidden_keys(kp)
        if not loaded_from_file:
            sys.stderr.write(
                f"ERROR: forbidden-keys-file parsed 0 valid public keys (refusing empty/unrecognized inventory): {kp}\n"
            )
            return EXIT_ERROR
        for label, raw in loaded_from_file:
            if raw not in seen_forbidden_raw:
                seen_forbidden_raw.add(raw)
                forbidden_keys.append((label, raw))

    if args.min_forbidden_keys > 0 and len(forbidden_keys) < args.min_forbidden_keys:
        sys.stderr.write(
            f"ERROR: loaded {len(forbidden_keys)} deduplicated forbidden key(s), "
            f"fewer than required --min-forbidden-keys={args.min_forbidden_keys}\n"
        )
        return EXIT_ERROR

    violations: list[Violation] = []
    repo_reports: list[dict] = []
    binary_reports: list[dict] = []

    for repo_arg in args.repo:
        repo_path = Path(repo_arg).resolve()
        if not repo_path.is_dir():
            sys.stderr.write(f"ERROR: repository path is not a directory: {repo_path}\n")
            return EXIT_ERROR

        local_adrs = list(adrs)
        local_allowlist = list(allowlist_globs)
        auto_reg = repo_path / "ADR" / "adr-registry.toml"
        if args.adr_registry is None and auto_reg.is_file():
            try:
                local_adrs, local_allowlist = load_adr_registry(auto_reg)
            except RuntimeError as exc:
                sys.stderr.write(f"ERROR: {exc}\n")
                return EXIT_ERROR

        before = len(violations)
        scanned = scan_source_repo(
            repo_path,
            local_adrs,
            local_allowlist,
            strict_tests=args.strict_tests,
            violations=violations,
        )
        repo_reports.append(
            {
                "repo": str(repo_path),
                "files_scanned": scanned,
                "violations": len(violations) - before,
            }
        )

    for bin_arg in args.binary:
        bin_path = Path(bin_arg).resolve()
        if not bin_path.is_file():
            sys.stderr.write(f"ERROR: binary path is not a file: {bin_path}\n")
            return EXIT_ERROR
        binary_reports.append(scan_binary(bin_path, forbidden_keys, violations))

    by_rule: dict[str, int] = {}
    for v in violations:
        by_rule[v.rule_id] = by_rule.get(v.rule_id, 0) + 1

    status = "PASS" if not violations else "FAIL"
    exit_code = EXIT_PASS if not violations else EXIT_VIOLATION

    report = {
        "gate": "ADR-014-verify-generic-product",
        "status": status,
        "exit_code": exit_code,
        "total_violations": len(violations),
        "by_rule": dict(sorted(by_rule.items())),
        "forbidden_keys_loaded": len(forbidden_keys),
        "repos": repo_reports,
        "binaries": binary_reports,
        "violations": [asdict(v) for v in violations],
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== ADR-014 Product-Generality Gate: {status} (exit {exit_code}) ===")
        for rr in repo_reports:
            print(f"  [REPO] {rr['repo']} — {rr['files_scanned']} files scanned, {rr['violations']} violation(s)")
        for br in binary_reports:
            print(
                f"  [BIN]  {br['path']} ({br['size_bytes']} B) — "
                f"user_paths={br['user_path_hits']}, "
                f"house_markers={sum(br['house_marker_hits'].values())}, "
                f"forbidden_keys={br['forbidden_key_hits']}"
            )
        if by_rule:
            print("  Violations by rule:")
            for rid, cnt in sorted(by_rule.items()):
                print(f"    - {rid}: {cnt}")
        if violations:
            shown = violations[: args.max_display]
            print(f"  First {len(shown)} of {len(violations)} violation(s):")
            for v in shown:
                loc = f"{v.target}:{v.line}" if v.line else v.target
                print(f"    [{v.rule_id}/{v.severity}] {loc} — {v.message} (match: {v.match!r})")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
