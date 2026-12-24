#!/usr/bin/env bash
# Integration check only. No GPIO, serial access, permanent installation or service.
set -euo pipefail
umask 077
export LC_ALL=C
if [[ $# != 5 ]]; then
    echo "usage: $0 user@host known_hosts identity_file local-room-light linux-room-light" >&2
    exit 64
fi
# Bash 3.2 can continue after a failed standalone [[ ... ]] under set -e.
peer=$1 pins=$2 identity=$3 app=$4 arm=$5
[[ $peer =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*@[a-zA-Z0-9][a-zA-Z0-9.-]*$ ]] || exit 64
[[ -f $pins && -s $pins && -f $identity && -s $identity ]] || exit 64
[[ -f $app && -x $app && -f $arm && -s $arm ]] || exit 64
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
[[ $remote =~ ^/tmp/room-light\.[a-zA-Z0-9]{10}$ ]] || exit 1
echo 'Authenticated SSH · mlkem768x25519-sha256 · chacha20-poly1305@openssh.com'
run() { link "set -eu; umask 077; cd '$remote'; $1"; }
digest=$(shasum -a 256 <"$arm" | cut -d' ' -f1)
[[ $digest =~ ^[0-9a-f]{64}$ ]] || exit 1
run "cat > room-light; echo '$digest  room-light' | sha256sum -c -; chmod 700 room-light; mkdir pins; test \"\$(uname -m)\" = aarch64; uname -m" <"$arm"
echo "Receiver SHA-256 $digest"
"$app" prepare "$tmp/kit" unit-a
for pin in target builder.pub approver.pub; do
    run "cat > pins/$pin" <"$tmp/kit/pins/$pin"
done
run './room-light enroll device pins device.pub && cat device.pub' </dev/null >"$tmp/kit/auditor/device.pub"
"$app" pack "$tmp/kit/builder" 1 "$tmp/pkg"
"$app" approve "$tmp/kit/approver" unit-a "$tmp/pkg" "$tmp/original"
perl -0777 -pe 's/LIGHT 1/LIGHT 2/ or die "missing test action"' "$tmp/original" >"$tmp/changed"
verify_report() {
    local packet=$1 report=$2 decision=$3 result sum
    result=$("$app" verify "$tmp/kit/auditor" "$tmp/$packet" "$tmp/$report")
    sum=$(shasum -a 256 <"$tmp/$report" | cut -d' ' -f1)
    [[ $sum =~ ^[0-9a-f]{64}$ && $result == "VERIFIED unit-a · $decision · SHA256 $sum" ]] || {
        echo "Unexpected signed report for $report" >&2
        exit 1
    }
    echo "$result"
}
check() {
    local packet=$1 report=$2 code=$3 decision=$4
    # Every call starts a new receiver process against the same durable ledger.
    run "cat > $report.in; rc=0; ./room-light apply device $report.in $report.out >&2 || rc=\$?; test \$rc = $code; cat $report.out" \
        <"$tmp/$packet" >"$tmp/$report"
    verify_report "$packet" "$report" "$decision"
}
check changed refusal 2 'REFUSED PACKAGE SIGNATURE'
check original first 0 'SIMULATED LIGHT 1'
check original replay 3 REPLAY
expect_invalid() {
    local report=$1 rc=0 reason
    reason=$("$app" verify "$tmp/kit/auditor" "$tmp/original" "$tmp/$report" 2>&1) || rc=$?
    [[ $rc == 4 && $reason == 'HELD receipt verification failed' ]] || {
        echo "Expected verification failure for $report" >&2
        exit 1
    }
}
expect_invalid refusal
"$app" inspect-json "$tmp/kit/auditor" "$tmp/original" "$tmp/replay" >"$tmp/inspection"
perl -MJSON::PP -0777 -ne '
    my $s = decode_json($_);
    my $r = $s->{reports};
    die "unexpected replay inspection" unless
        $s->{finding} eq "CONSUMED" && $s->{physical_outcome} eq "UNKNOWN" &&
        JSON::PP::is_bool($s->{retry_allowed}) && !$s->{retry_allowed} &&
        $r->{verified} == 1 && $r->{replay} == 1;
    print;
' "$tmp/inspection"
perl -0777 -pe 's/SIMULATED LIGHT 1/SIMULATED LIGHT 2/ or die "missing decision"' "$tmp/first" >"$tmp/edited"
expect_invalid edited
# Compare a genuine signed refusal with a complete chain of evidence. The
# receiver signature authenticates its statement even for a changed request.
cp "$tmp/kit/pins/builder.pub" "$tmp/kit/pins/approver.pub" "$tmp/kit/auditor/"
audit_chain() {
    local packet=$1 expected=$2 want=$3 rc=0
    shift 3
    "$app" audit-json "$tmp/kit/auditor" "$tmp/$packet" "$@" >"$tmp/audit" || rc=$?
    test "$rc" = "$want"
    EXPECT="$expected" perl -MJSON::PP -0777 -ne '
        my $s = decode_json($_);
        my $invalid = $ENV{EXPECT} eq "INVALID";
        die "unexpected audit result" unless
            $s->{device_finding} eq $ENV{EXPECT} &&
            JSON::PP::is_bool($s->{provenance_verified}) &&
            !!$s->{provenance_verified} == !$invalid &&
            $s->{physical_outcome} eq "UNKNOWN";
        for my $key (qw(freshness_asserted current_permission_asserted retry_allowed)) {
            die "unexpected permission claim" unless JSON::PP::is_bool($s->{$key}) && !$s->{$key};
        }
        die "unexpected report summary" if $invalid == exists $s->{reports};
    ' "$tmp/audit"
}
audit_chain changed INVALID 4 "$tmp/refusal"
audit_chain original CONSUMED 0 "$tmp/replay"
audit_chain original SIMULATED 0 "$tmp/first" "$tmp/replay"
audit_chain original INVALID 4 "$tmp/first" "$tmp/edited"
echo 'PASS · builder, approver and device audited offline, changed request and mixed invalid reports rejected'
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
    code=$(run "cat $side.code" </dev/null)
    case "$code" in
        0) verify_report race "$side" 'SIMULATED LIGHT 1' ;;
        3) verify_report race "$side" REPLAY ;;
        *) exit 1 ;;
    esac
done
echo 'PASS · two processes, one admission'

# Simulate losing only the claim files. Keep the surviving journal head.
run 'mv device/received saved-claims && mkdir device/received' </dev/null
check original damaged 4 'HELD CHECK STORAGE OR PINS'
echo 'PASS · missing claim files held for review'
