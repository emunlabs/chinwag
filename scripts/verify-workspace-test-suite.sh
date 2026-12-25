#!/usr/bin/env bash
# scripts/verify-workspace-test-suite.sh
#
# Monotonic Test-Count Ratchet & CORE Build/Test Verification Gate
#
# Guarantees:
# 1. Optionally require the expected revision to be an ancestor of HEAD.
# 2. Runs cargo fmt --all -- --check and cargo clippy --locked --workspace -- -D warnings.
# 3. Executes 100% of CORE's chinwag-cli unit, binary, and adversarial integration tests
#    plus the full workspace test suite.
# 4. Enforces a strict Monotonic Test-Count Ratchet Floor:
#    - chinwag-cli lib unit tests:               >= 298
#    - chinwag-cli lib + p0_adversarial tests:   >= 320
#    - chinwag-cli total tests across targets:   >= 408
#    - workspace total passing tests:            >= 766
#    - total failed tests:                       == 0
# 5. Builds and smoke-tests the release binary: cargo build --release --bin chinwag --locked.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.local/bin:/opt/homebrew/bin:/usr/bin:/bin:$PATH"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.97.1}"
if [[ -d "${HOME}/.chinwag-native-inputs" ]]; then
  export CHINWAG_PRIVATE_CRSQL_INPUTS="${CHINWAG_PRIVATE_CRSQL_INPUTS:-$HOME/.chinwag-native-inputs}"
fi
ensure_owned_nosymlink_dir() {
  local target_dir="$1"
  python3 - "$HOME" "$target_dir" <<'PY'
import os
import stat
import sys

home_dir = sys.argv[1]
target_dir = sys.argv[2]

if not os.path.isabs(home_dir) or not os.path.isabs(target_dir):
    raise SystemExit("FAIL: HOME and test root must be absolute paths")

uid = os.getuid()

def check_existing_prefix(path: str, must_own: bool) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise SystemExit(f"FAIL: refusing symlink component in test root path: {path}")
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f"FAIL: non-directory component in test root path: {path}")
    if (st.st_mode & 0o002) != 0:
        raise SystemExit(f"FAIL: refusing world-writable ancestor in test root path: {path}")
    if must_own and st.st_uid != uid:
        raise SystemExit(f"FAIL: directory {path} is owned by uid {st.st_uid}, expected {uid}")

parts = [p for p in target_dir.split("/") if p]
cur = "/"
check_existing_prefix(cur, must_own=False)
home_norm = home_dir.rstrip("/") or "/"

for part in parts:
    cur = os.path.join(cur, part)
    in_home_subtree = (cur == home_norm) or cur.startswith(home_norm + "/")
    if os.path.lexists(cur):
        check_existing_prefix(cur, must_own=in_home_subtree)
    else:
        if not in_home_subtree:
            raise SystemExit(f"FAIL: refusing to create directory outside HOME: {cur}")
        os.mkdir(cur, 0o700)
        check_existing_prefix(cur, must_own=True)

check_existing_prefix(target_dir, must_own=True)
fd = os.open(target_dir, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    st_fd = os.fstat(fd)
    if not stat.S_ISDIR(st_fd.st_mode) or st_fd.st_uid != uid:
        raise SystemExit(f"FAIL: opened test root {target_dir} failed ownership/type check")
    os.fchmod(fd, 0o700)
finally:
    os.close(fd)
PY
}

if [[ -z "${CHINWAG_RECOVERY_TEST_ROOT:-}" ]]; then
  DEFAULT_RECOVERY_ROOT="${HOME}/.cache/chinwag-recovery-test-root"
  ensure_owned_nosymlink_dir "$DEFAULT_RECOVERY_ROOT"
  export CHINWAG_RECOVERY_TEST_ROOT="$DEFAULT_RECOVERY_ROOT"
fi
if [[ "${TMPDIR:-/tmp}" == /tmp* || "${TMPDIR:-}" == /var/* || "${TMPDIR:-}" == /private/* ]]; then
  DEFAULT_TEST_TMP="${HOME}/.cache/chinwag-test-tmp"
  ensure_owned_nosymlink_dir "$DEFAULT_TEST_TMP"
  export TMPDIR="$DEFAULT_TEST_TMP"
fi

# Monotonic Ratchet Floors (NEVER lower these numbers; only ratchet UP as CORE adds tests)
RATCHET_CORE_COMBINED_FLOOR="${RATCHET_CORE_COMBINED_FLOOR:-320}"
RATCHET_CHINWAG_CLI_LIB_FLOOR="${RATCHET_CHINWAG_CLI_LIB_FLOOR:-298}"
RATCHET_CHINWAG_CLI_P0_ADV_FLOOR="${RATCHET_CHINWAG_CLI_P0_ADV_FLOOR:-22}"
RATCHET_CHINWAG_CLI_TOTAL_FLOOR="${RATCHET_CHINWAG_CLI_TOTAL_FLOOR:-408}"
RATCHET_WORKSPACE_TOTAL_FLOOR="${RATCHET_WORKSPACE_TOTAL_FLOOR:-766}"

SKIP_RELEASE_BUILD=0
for arg in "$@"; do
  case "$arg" in
    --skip-release-build) SKIP_RELEASE_BUILD=1 ;;
    *) echo "Usage: $0 [--skip-release-build]" >&2; exit 2 ;;
  esac
done

echo "==> [1/5] Checking the configured workspace baseline..."
if [[ -n "${CHINWAG_EXPECTED_BASE:-}" ]]; then
  [[ "$CHINWAG_EXPECTED_BASE" =~ ^[0-9a-f]{40}$ ]] || exit 2
  git merge-base --is-ancestor "$CHINWAG_EXPECTED_BASE" HEAD
fi

echo "==> [2/5] Running H2 Cleanroom formatting & Clippy gates..."
cargo fmt --all -- --check
cargo clippy --locked --workspace -- -D warnings

echo "==> [3/5] Running CORE chinwag-cli & workspace test suites..."
TEST_LOG="$(mktemp "${TMPDIR:-/tmp}/chinwag-core-tests.XXXXXX")"
trap 'rm -f "$TEST_LOG"' EXIT

# Run workspace tests (excluding legacy chinwag-ui crate per tombstone-never-use-or-mention-dioxus-v1)
# with --test-threads=4 to prevent subprocess timing starvation in chinwag-seed owned_process tests.
cargo test --locked --workspace -- --test-threads=4 2>&1 | tee "$TEST_LOG"

echo "==> [4/5] Evaluating Monotonic Test-Count Ratchet Gate..."
python3 - "$TEST_LOG" \
  "$RATCHET_CORE_COMBINED_FLOOR" \
  "$RATCHET_CHINWAG_CLI_LIB_FLOOR" \
  "$RATCHET_CHINWAG_CLI_P0_ADV_FLOOR" \
  "$RATCHET_CHINWAG_CLI_TOTAL_FLOOR" \
  "$RATCHET_WORKSPACE_TOTAL_FLOOR" <<'PY'
import re
import sys

log_path = sys.argv[1]
core_floor = int(sys.argv[2])
cli_lib_floor = int(sys.argv[3])
cli_p0_adv_floor = int(sys.argv[4])
cli_total_floor = int(sys.argv[5])
workspace_floor = int(sys.argv[6])

with open(log_path, "r", encoding="utf-8", errors="replace") as f:
    lines = f.readlines()

current_target = ""
in_chinwag_cli_section = False
cli_lib_passed = 0
cli_p0_adv_passed = 0
cli_total_passed = 0
workspace_passed = 0
workspace_failed = 0
suite_count = 0

running_re = re.compile(r"^\s*Running\s+(.*)$")
doctest_re = re.compile(r"^\s*Doc-tests\s+(\S+)")
result_re = re.compile(
    r"^test result:\s+(\w+)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored"
)

for raw in lines:
    line = raw.strip()
    m_run = running_re.match(line)
    if m_run:
        current_target = m_run.group(1)
        if "deps/chinwag_cli-" in current_target:
            in_chinwag_cli_section = True
        elif "unittests src/lib.rs" in current_target and "deps/chinwag_cli-" not in current_target:
            in_chinwag_cli_section = False
        continue
    m_doc = doctest_re.match(line)
    if m_doc:
        crate_name = m_doc.group(1)
        current_target = f"Doc-tests {crate_name}"
        in_chinwag_cli_section = (crate_name == "chinwag_cli")
        continue
    m_res = result_re.match(line)
    if m_res:
        status, passed_s, failed_s, _ = m_res.groups()
        passed = int(passed_s)
        failed = int(failed_s)
        suite_count += 1
        workspace_passed += passed
        workspace_failed += failed

        if "deps/chinwag_cli-" in current_target:
            cli_lib_passed += passed
            cli_total_passed += passed
        elif "deps/p0_adversarial-" in current_target or "tests/p0_adversarial.rs" in current_target:
            cli_p0_adv_passed += passed
            cli_total_passed += passed
        elif in_chinwag_cli_section:
            cli_total_passed += passed

core_combined = cli_lib_passed + cli_p0_adv_passed

print(f"    Test Ratchet Summary:")
print(f"      - chinwag-cli lib unit tests:             {cli_lib_passed} (floor >= {cli_lib_floor})")
print(f"      - chinwag-cli p0_adversarial tests:       {cli_p0_adv_passed} (floor >= {cli_p0_adv_floor})")
print(f"      - CORE core (lib + p0_adversarial):  {core_combined} (floor >= {core_floor})")
print(f"      - chinwag-cli total tests across targets: {cli_total_passed} (floor >= {cli_total_floor})")
print(f"      - Workspace total passing tests:          {workspace_passed} (floor >= {workspace_floor})")
print(f"      - Workspace total failing tests:          {workspace_failed} (must be 0)")

errors = []
if workspace_failed != 0:
    errors.append(f"FAIL: {workspace_failed} test(s) failed")
if cli_lib_passed < cli_lib_floor:
    errors.append(f"FAIL: chinwag-cli lib tests ({cli_lib_passed}) dropped below ratchet floor ({cli_lib_floor})")
if cli_p0_adv_passed < cli_p0_adv_floor:
    errors.append(f"FAIL: chinwag-cli p0_adversarial tests ({cli_p0_adv_passed}) dropped below ratchet floor ({cli_p0_adv_floor})")
if core_combined < core_floor:
    errors.append(f"FAIL: CORE combined tests ({core_combined}) dropped below the configured ratchet floor ({core_floor})")
if cli_total_passed < cli_total_floor:
    errors.append(f"FAIL: chinwag-cli total tests ({cli_total_passed}) dropped below ratchet floor ({cli_total_floor})")
if workspace_passed < workspace_floor:
    errors.append(f"FAIL: workspace total tests ({workspace_passed}) dropped below ratchet floor ({workspace_floor})")

if errors:
    for e in errors:
        print(f"    {e}", file=sys.stderr)
    sys.exit(1)

print("    OK: Monotonic Test-Count Ratchet Gate PASSED.")
PY

if [[ "$SKIP_RELEASE_BUILD" -eq 0 ]]; then
  echo "==> [5/5] Building & verifying release chinwag binary (--locked)..."
  cargo build --release --bin chinwag --locked
  "${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release/chinwag" --version
  echo "==> ALL CORE BUILD & TEST GATES PASSED."
else
  echo "==> [5/5] Skipping release binary build (--skip-release-build)."
fi
