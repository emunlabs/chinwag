#!/usr/bin/env bash
# CHWG-PQC-01 Check C1: Redacted CI Filename + Content Secret-Leak Gate.
# Fails closed on tracked database artifacts, private key filenames (classical + PQC),
# and tracked secret material (PEM private keys, age secret keys, PQC seeds/keys, API keys)
# WITHOUT ever printing matched content or secret values to stdout/stderr.
set -euo pipefail

REPO_ROOT="${1:-$(git rev-parse --show-toplevel)}"
cd "$REPO_ROOT"

FAILED=0

# 1. Filename gate (classical + PQC + raw FIPS 204 .seed + hyphenated PQC + DB artifacts)
FORBIDDEN_PATH_RE='\.(crdb|crdb-shm|crdb-wal|leann|pem|key|p8|p12|pfx|agekey|seed)$|[_-](ed25519|seed|ml[-_]?dsa[-_0-9]*|slh[-_]?dsa[-_a-z0-9]*|x[-_]?wing|ml[-_]?kem[-_0-9]*)$'
LEAKED_FILES="$(git ls-files | grep -E "$FORBIDDEN_PATH_RE" || true)"
if [[ -n "$LEAKED_FILES" ]]; then
  echo "FAIL [C1:FORBIDDEN_FILENAME]: tracked database or private key path(s) detected:" >&2
  while IFS= read -r path; do
    [[ -n "$path" ]] && echo "  - ${path} (value redacted)" >&2
  done <<< "$LEAKED_FILES"
  FAILED=1
fi

# 2. Redacted content gate across tracked text files (git grep -I -l NEVER prints matched lines)
# Split sentinel tokens so this script never triggers its own rules.
DASH5="-----"
PEM_RE="${DASH5}BEGIN ([A-Z0-9 -]* )?PRIVATE KEY${DASH5}"
CHINWAG_ARMOR_RE="${DASH5}BEGIN CHINWAG (ML-DSA|SLH-DSA|XWING|ML-KEM) (SECRET|SEED|PRIVATE) KEY${DASH5}"
AGE_RE="AGE-SECRET-"'KEY-(PQ-)?1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{20,}'
PQC_JSON_RE='"(ml_?dsa_?(44|65|87)?|slh_?dsa(_?[0-9a-z]+)?|xwing|ml_?kem_?768)_(seed|secret|private)(_key|_hex|_b64url)?"[[:space:]]*:[[:space:]]*"[A-Za-z0-9+/_-]{32,}"'
API_RE='sk-''proj-[A-Za-z0-9_-]{20,}|xai''-[A-Za-z0-9_-]{20,}'

scan_rule() {
  local rule_id="$1"
  local pattern="$2"
  local hits
  hits="$(git grep -I -l -E -e "$pattern" -- . ':(exclude)scripts/ci-secret-leak-gate.sh' ':(exclude)scripts/test-ci-secret-leak-gate.sh' || true)"
  if [[ -n "$hits" ]]; then
    echo "FAIL [C1:${rule_id}]: secret-shaped content detected (values strictly redacted):" >&2
    while IFS= read -r path; do
      [[ -n "$path" ]] && echo "  - ${path} [rule=${rule_id}]" >&2
    done <<< "$hits"
    FAILED=1
  fi
}

scan_rule "PEM_PRIVATE_KEY" "$PEM_RE"
scan_rule "CHINWAG_PQC_ARMOR" "$CHINWAG_ARMOR_RE"
scan_rule "AGE_SECRET_KEY" "$AGE_RE"
scan_rule "PQC_SEED_JSON" "$PQC_JSON_RE"
scan_rule "API_SECRET_KEY" "$API_RE"

if [[ "$FAILED" -ne 0 ]]; then
  echo "FAIL [C1]: CI secret-leak gate blocked commit (all matched values redacted)." >&2
  exit 1
fi

echo "OK [C1]: Redacted filename + content secret-leak gate passed (0 findings)."
