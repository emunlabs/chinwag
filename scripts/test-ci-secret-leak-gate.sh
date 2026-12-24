#!/usr/bin/env bash
# Synthetic non-secret self-test for CHWG-PQC-01 Check C1 (scripts/ci-secret-leak-gate.sh).
# Verifies: (1) clean repo passes with 0 findings; (2) every filename and content rule fails closed;
# (3) ZERO synthetic secret payloads are echoed to stdout or stderr.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GATE="$REPO_ROOT/scripts/ci-secret-leak-gate.sh"
chmod +x "$GATE"

echo "=== [C1-TEST 1] Clean repo must pass ==="
"$GATE" "$REPO_ROOT"

TMPDIR_BASE="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_BASE"' EXIT

make_repo() {
  local dir="$1"
  mkdir -p "$dir"
  git -C "$dir" init -q
  git -C "$dir" config user.name "Synthetic Test"
  git -C "$dir" config user.email "synthetic@example.invalid"
  git -C "$dir" config commit.gpgSign false
}

assert_blocked_redacted() {
  local label="$1"
  local relpath="$2"
  local content="$3"
  local canary="$4"
  local dir="$TMPDIR_BASE/$label"
  make_repo "$dir"
  mkdir -p "$dir/$(dirname "$relpath")"
  printf '%s\n' "$content" > "$dir/$relpath"
  git -C "$dir" add "$relpath"
  local out
  set +e
  out="$("$GATE" "$dir" 2>&1)"
  local rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    echo "ERROR: fixture [$label] unexpectedly PASSED!" >&2
    exit 1
  fi
  if [[ -n "$canary" ]] && printf '%s' "$out" | grep -Fq "$canary"; then
    echo "ERROR: fixture [$label] LEAKED synthetic canary value in gate output!" >&2
    exit 1
  fi
  local hash
  hash="$(printf '%s' "$content" | shasum -a 256 | awk '{print $1}')"
  echo "PASS [C1-BLOCKED-REDACTED] fixture=$label path=$relpath fixture_sha256=$hash rc=$rc"
}

DASH5="-----"
# Filename fixtures (synthetic non-secret contents)
assert_blocked_redacted "fname_ed25519" "keys/synth_ed25519" "synthetic-placeholder-only" "synthetic-placeholder-only"
assert_blocked_redacted "fname_mldsa65" "keys/synth_mldsa65" "synthetic-placeholder-only" "synthetic-placeholder-only"
assert_blocked_redacted "fname_mldsa87" "keys/synth_mldsa87" "synthetic-placeholder-only" "synthetic-placeholder-only"
assert_blocked_redacted "fname_slhdsa" "keys/synth_slhdsa192s" "synthetic-placeholder-only" "synthetic-placeholder-only"
assert_blocked_redacted "fname_xwing" "keys/synth_xwing" "synthetic-placeholder-only" "synthetic-placeholder-only"
assert_blocked_redacted "fname_key_ext" "keys/synth_pqc.key" "synthetic-placeholder-only" "synthetic-placeholder-only"
assert_blocked_redacted "fname_pem_ext" "keys/synth_pqc.pem" "synthetic-placeholder-only" "synthetic-placeholder-only"
assert_blocked_redacted "fname_seed_ext" "keys/seat_mldsa65.seed" "synthetic-placeholder-only" "synthetic-placeholder-only"
assert_blocked_redacted "fname_hyphen_mldsa" "keys/owner-ml-dsa-65" "synthetic-placeholder-only" "synthetic-placeholder-only"

# Content fixtures (benign file extensions, synthetic non-secret canary strings)
assert_blocked_redacted "content_pem_mldsa" "docs/sample.txt" \
  "${DASH5}BEGIN ML-DSA PRIVATE KEY${DASH5}
SYNTHETIC_MLDSA_CANARY_DO_NOT_ECHO_9911" \
  "SYNTHETIC_MLDSA_CANARY_DO_NOT_ECHO_9911"

assert_blocked_redacted "content_pem_slhdsa" "docs/sample.txt" \
  "${DASH5}BEGIN SLH-DSA PRIVATE KEY${DASH5}
SYNTHETIC_SLHDSA_CANARY_DO_NOT_ECHO_9922" \
  "SYNTHETIC_SLHDSA_CANARY_DO_NOT_ECHO_9922"

assert_blocked_redacted "content_pem_openssh" "docs/sample.txt" \
  "${DASH5}BEGIN OPENSSH PRIVATE KEY${DASH5}
SYNTHETIC_OPENSSH_CANARY_DO_NOT_ECHO_9933" \
  "SYNTHETIC_OPENSSH_CANARY_DO_NOT_ECHO_9933"

assert_blocked_redacted "content_age_secret" "docs/backup.txt" \
  "AGE-SECRET-""KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ" \
  "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"

assert_blocked_redacted "content_age_pq_secret" "docs/backup_pq.txt" \
  "AGE-SECRET-""KEY-PQ-1PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP" \
  "PPPPPPPPPPPPPPPPPPPPPPPPPPPPPPP"

assert_blocked_redacted "content_pqc_json_mldsa" "config/test.json" \
  '{"mldsa65_seed_hex":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}' \
  "0123456789abcdef0123456789abcdef"

assert_blocked_redacted "content_pqc_json_slhdsa" "config/test.json" \
  '{"slhdsa_seed_hex":"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}' \
  "fedcba9876543210fedcba9876543210"

assert_blocked_redacted "content_pqc_json_xwing" "config/test.json" \
  '{"xwing_seed_hex":"aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"}' \
  "aabbccddeeff00112233445566778899"

assert_blocked_redacted "content_chinwag_armor" "docs/armor.txt" \
  "${DASH5}BEGIN CHINWAG ML-DSA SEED KEY${DASH5}
SYNTHETIC_ARMOR_CANARY_9944" \
  "SYNTHETIC_ARMOR_CANARY_9944"

echo "ALL C1 SYNTHETIC FIXTURE CHECKS PASSED (18/18 blocked + strictly redacted, 0 clean false positives)."
