#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
BIN="${ROOM_LIGHT_BIN:-room-light}"
[ -x "$BIN" ] || command -v "$BIN" >/dev/null 2>&1 || fail "missing $BIN"
case "$BIN" in /*) ;; */*) BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")" ;; esac
is_ossl35() {
  case "$("$1" version 2>/dev/null || true)" in
    OpenSSL\ 3.[5-9].*|OpenSSL\ 3.[1-9][0-9].*|OpenSSL\ [4-9].*|OpenSSL\ [1-9][0-9].*) return 0 ;;
  esac
  return 1
}
OPENSSL=""
if [ -n "${OPENSSL_BIN:-}" ]; then
  is_ossl35 "$OPENSSL_BIN" || fail "OPENSSL_BIN must be OpenSSL 3.5+"
  OPENSSL="$OPENSSL_BIN"
else
  for c in openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    if is_ossl35 "$c"; then OPENSSL="$c"; break; fi
  done
fi
[ -n "$OPENSSL" ] || fail "OpenSSL 3.5+ required"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rl.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT INT TERM
PRIV="$WORK/k.pem"; PUB="$WORK/trust.pub"
"$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$PRIV" 2>/dev/null || fail "keygen failed"
"$OPENSSL" pkey -in "$PRIV" -pubout -outform DER -out "$PUB" || fail "pub export failed"
[ -s "$PUB" ] && "$OPENSSL" pkey -pubin -inform DER -in "$PUB" -noout >/dev/null 2>&1 || fail "bad trust.pub"
nonce() { "$OPENSSL" rand -hex 16 | tr -d '\r\n' | tr 'A-F' 'a-f'; }
mkcmd() {
  printf 'LIGHT %s %s' "$1" "$3" > "$2"
  [ "$(wc -c < "$2" | tr -d '[:space:]')" -eq 40 ] || fail "cmd size"
  grep -Eq '^LIGHT [0-9] [0-9a-f]{32}$' "$2" || fail "cmd format"
}
sign() {
  "$OPENSSL" pkeyutl -sign -inkey "$PRIV" -rawin -in "$1" -out "$2" || fail "sign failed"
  [ "$(wc -c < "$2" | tr -d '[:space:]')" -eq 3309 ] || fail "sig size"
  "$OPENSSL" pkeyutl -verify -pubin -inkey "$PUB" -keyform DER -rawin -in "$1" -sigfile "$2" >/dev/null || fail "verify failed"
}
N1="$(nonce)"; N2="$(nonce)"; [ "$N1" != "$N2" ] || fail "duplicate ID"
mkcmd 1 "$WORK/c1" "$N1"; mkcmd 2 "$WORK/changed" "$N1"; mkcmd 2 "$WORK/c2" "$N2"
sign "$WORK/c1" "$WORK/s1"; sign "$WORK/c2" "$WORK/s2"; rm -f "$PRIV"
cd "$WORK"
"$BIN" init
recv() {
  cp "$1" command; cp "$2" command.sig; rc=0
  "$BIN" receive >out 2>err || rc=$?
  [ "$rc" = "$3" ] && [ "$(cat out)" = "$4" ] || fail "$1 returned $rc $(cat out), expected $3 $4"
  printf 'PASS  %s → %s\n' "$1" "$4"
}
recv changed s1 2 REJECT
recv c1 s1 0 'SIMULATED LIGHT 1'
recv c2 s2 0 'SIMULATED LIGHT 2'
recv c2 s2 3 REPLAY
mv received previous; mkdir received
recv c2 s2 4 ''
echo 'PASS  empty replacement journal held'
