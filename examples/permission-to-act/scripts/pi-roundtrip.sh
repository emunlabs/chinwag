#!/usr/bin/env bash
# Integration check only. No GPIO, serial access, permanent installation or service.
set -euo pipefail
umask 077
export LC_ALL=C
if [[ $# != 5 ]]; then
    echo "usage: $0 user@host known_hosts identity_file local-room-light linux-room-light" >&2
    exit 64
fi
peer=$1 pins=$2 identity=$3 app=$4 arm=$5
[[ $peer =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]]
[[ -s $pins && -s $identity && -x $app && -s $arm ]]
tmp=$(mktemp -d)
remote=
link() {
    ssh -F /dev/null -T -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
        -o ForwardAgent=no -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null \
        -o "UserKnownHostsFile=$pins" -o UpdateHostKeys=no -o ConnectTimeout=8 \
        -o ServerAliveInterval=6 -o ServerAliveCountMax=2 -o KexAlgorithms=mlkem768x25519-sha256 \
        -o Ciphers=chacha20-poly1305@openssh.com -i "$identity" "$peer" "$@"
}
cleanup() {
    local status=$?
    trap - EXIT
    if [[ $remote =~ ^/tmp/room-light\.[a-zA-Z0-9]{10}$ ]]; then
        link "rm -rf -- '$remote' && test ! -e '$remote'" </dev/null || {
            echo "Check disposable receiver directory $remote" >&2
            status=1
        }
    fi
    rm -rf -- "$tmp"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
remote=$(link 'umask 077; mktemp -d /tmp/room-light.XXXXXXXXXX' </dev/null)
[[ $remote =~ ^/tmp/room-light\.[a-zA-Z0-9]{10}$ ]]
echo 'Authenticated SSH · mlkem768x25519-sha256 · chacha20-poly1305@openssh.com'
run() { link "set -eu; umask 077; cd '$remote'; $1"; }
digest=$(shasum -a 256 <"$arm" | cut -d' ' -f1)
[[ $digest =~ ^[0-9a-f]{64}$ ]]
run "cat > room-light; echo '$digest  room-light' | sha256sum -c -; chmod 700 room-light; mkdir pins; uname -m" <"$arm"
echo "Receiver SHA-256 $digest"
"$app" prepare "$tmp/kit" unit-a
for pin in target builder.pub approver.pub; do
    run "cat > pins/$pin" <"$tmp/kit/pins/$pin"
done
run './room-light enroll device pins device.pub && cat device.pub' </dev/null >"$tmp/kit/auditor/device.pub"
"$app" pack "$tmp/kit/builder" 1 "$tmp/pkg"
"$app" approve "$tmp/kit/approver" unit-a "$tmp/pkg" "$tmp/original"
perl -pe 's/LIGHT 1/LIGHT 2/' "$tmp/original" >"$tmp/changed"
if cmp -s "$tmp/changed" "$tmp/original"; then exit 1; fi
check() {
    local packet=$1 report=$2 code=$3 decision=$4 result
    # Every call starts a new receiver process against the same durable ledger.
    run "cat > $report.in; rc=0; ./room-light apply device $report.in $report.out >&2 || rc=\$?; test \$rc = $code; cat $report.out" \
        <"$tmp/$packet" >"$tmp/$report"
    result=$("$app" verify "$tmp/kit/auditor" "$tmp/$packet" "$tmp/$report")
    [[ $result == "VERIFIED unit-a · $decision · SHA256 "* ]]
    echo "$result"
}
check changed refusal 2 'REFUSED PACKAGE SIGNATURE'
check original first 0 'SIMULATED LIGHT 1'
check original replay 3 REPLAY
if "$app" verify "$tmp/kit/auditor" "$tmp/original" "$tmp/refusal" >/dev/null 2>&1; then
    echo 'Unexpected acceptance of a different request' >&2
    exit 1
fi
"$app" inspect-json "$tmp/kit/auditor" "$tmp/original" "$tmp/replay"
perl -pe 's/SIMULATED LIGHT 1/SIMULATED LIGHT 2/' "$tmp/first" >"$tmp/edited"
if "$app" verify "$tmp/kit/auditor" "$tmp/original" "$tmp/edited" >/dev/null 2>&1; then
    echo 'Unexpected acceptance of an edited receipt' >&2
    exit 1
fi
echo 'PASS · changed command refused, original simulated once, replay refused, mismatched and edited reports rejected'

# A separate authorization races across two processes on the disposable receiver.
"$app" approve "$tmp/kit/approver" unit-a "$tmp/pkg" "$tmp/race"
run 'cat > race.in
attempt() {
    rc=0
    ./room-light apply device race.in "$1.out" >&2 || rc=$?
    echo "$rc" > "$1.code"
}
attempt left &
pid=$!
attempt right
wait "$pid"
case "$(cat left.code),$(cat right.code)" in
    0,3|3,0) ;;
    *) exit 1 ;;
esac' <"$tmp/race"
for side in left right; do
    run "cat $side.out" </dev/null >"$tmp/$side"
    "$app" verify "$tmp/kit/auditor" "$tmp/race" "$tmp/$side" >>"$tmp/verified"
done
grep -F 'VERIFIED unit-a · SIMULATED LIGHT 1 ·' "$tmp/verified"
grep -F 'VERIFIED unit-a · REPLAY ·' "$tmp/verified"
echo 'PASS · two processes, one admission'

# Simulate losing only the claim files. Keep the surviving journal head.
run 'mv device/received saved-claims && mkdir device/received' </dev/null
check original damaged 4 'HELD CHECK STORAGE OR PINS'
echo 'PASS · missing claim files held for review'
