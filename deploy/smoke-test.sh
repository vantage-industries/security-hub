set -eu

BASE="${BASE:-http://127.0.0.1:8080/api/v1}"
USERNAME="${USERNAME:-owner}"
PASSWORD="${1:-${PASSWORD:-CorrectHorseBatteryStaple1}}"
PSK_FILE="${PSK_FILE:-/etc/hostapd/securityhub-wpa-psk}"
DB="${DB:-/var/lib/securityhub/securityhub.db}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

say() { printf '\n== %s\n' "$1"; }
field() { sed -n 's/.*"'"$1"'":"\([^"]*\)".*/\1/p' "$2" | head -1; }
num() { sed -n 's/.*"'"$1"'":\([0-9][0-9]*\).*/\1/p' "$2" | head -1; }

post() {
    body="$1"; path="$2"; out="${3:-$WORK/out.json}"
    wget -q -O "$out" \
        --header="Content-Type: application/json" \
        --header="Cookie: sh_session=$SESSION" \
        --header="X-CSRF-Token: $CSRF" \
        --post-data="$body" \
        "$BASE$path" 2>"$WORK/err.txt" && return 0
    sed -n 's/.*server returned error: //p' "$WORK/err.txt" | head -1
    return 1
}

get() {
    wget -q -O "${2:-$WORK/out.json}" --header="Cookie: sh_session=$SESSION" "$BASE$1"
}

say "0. is the API up and claimed"
wget -q -O "$WORK/setup.json" "$BASE/setup/status"
cat "$WORK/setup.json"; echo
if grep -q 'true' "$WORK/setup.json"; then
    echo "FAIL: the appliance has no owner yet. Bootstrap first:"
    echo "  journalctl -u security-hub-api.service --no-pager | grep -A2 'one-time token'"
    exit 1
fi

say "1. log in"
wget -q -S -O "$WORK/login.json" \
    --header="Content-Type: application/json" \
    --post-data="{\"username\":\"$USERNAME\",\"password\":\"$PASSWORD\"}" \
    "$BASE/auth/login" 2>"$WORK/login.headers"
SESSION="$(sed -n 's/.*sh_session=\([A-Za-z0-9_-]*\).*/\1/p' "$WORK/login.headers" | head -1)"
CSRF="$(field csrf_token "$WORK/login.json")"
[ -n "$SESSION" ] || { echo "FAIL: no session cookie in the login response"; exit 1; }
[ -n "$CSRF" ] || { echo "FAIL: no csrf_token in the login response"; exit 1; }
echo "session=${SESSION%"${SESSION#????????}"}...  csrf=${CSRF%"${CSRF#????????}"}..."

say "2. enrol a device"
MAC="5c:e9:31:ab:cd:ef"
post "{\"display_name\":\"Smoke test camera\",\"mac\":\"$MAC\"}" /devices/enroll "$WORK/enroll.json" || {
    echo "FAIL: enrolment refused. If this says 409, the MAC is already enrolled —"
    echo "delete that device or change MAC= in this script."
    exit 1
}
PSK="$(field psk "$WORK/enroll.json")"
PSKID="$(field psk_id "$WORK/enroll.json")"
SSID="$(field ssid "$WORK/enroll.json")"
DEV="$(sed -n 's/.*"device":{"id":"\([^"]*\)".*/\1/p' "$WORK/enroll.json" | head -1)"
SYNC="$(field status "$WORK/enroll.json")"
printf 'device : %s\npsk    : %s (%s chars)\nssid   : %s\nsync   : %s\n' \
    "$DEV" "$PSK" "$(printf %s "$PSK" | wc -c | tr -d ' ')" "$SSID" "$SYNC"

say "3. the key is typable"
LEN="$(printf %s "$PSK" | wc -c | tr -d ' ')"
[ "$LEN" -le 12 ] && echo "ok   length $LEN <= 12" || echo "FAIL length $LEN"
printf %s "$PSK" | grep -q '[A-Z]' && echo "FAIL contains uppercase" || echo "ok   lowercase only"
printf %s "$PSK" | grep -q '[01lIoO]' && echo "FAIL confusable character" || echo "ok   no confusable characters"

say "4. the credential reached hostapd's file"
if [ -r "$PSK_FILE" ]; then
    if grep -q "keyid=$PSKID" "$PSK_FILE"; then
        echo "ok   $PSK_FILE carries keyid=$PSKID"
        grep "keyid=$PSKID" "$PSK_FILE" | sed 's/ [^ ]*$/ <psk redacted>/'
    else
        echo "FAIL $PSK_FILE has no entry for this PSK — the reconciler did not converge."
        echo "     credential_sync said: $SYNC"
        echo "     journalctl -u security-hub-api.service --no-pager | tail -30"
    fi
else
    echo "SKIP $PSK_FILE is not readable from here (run as root)"
fi

say "5. the passphrase is nowhere in the database"
if [ -r "$DB" ]; then
    HITS="$(grep -c "$PSK" "$DB" 2>/dev/null || true)"
    [ "${HITS:-0}" = "0" ] && echo "ok   not present in $DB" || echo "FAIL present $HITS times in $DB"
else
    echo "SKIP $DB is not readable from here"
fi

say "6. it is queued for an onboarding decision"
get /onboarding/pending "$WORK/pending.json"
grep -q "$DEV" "$WORK/pending.json" && echo "ok   queued" || echo "FAIL not in the pending queue"
echo "awaiting_first_connection: $(sed -n 's/.*"awaiting_first_connection":\(true\|false\).*/\1/p' "$WORK/enroll.json" | head -1)"

say "7. approve it into the camera segment"
post '{"vlan_id":40,"display_name":"Smoke test camera"}' "/onboarding/$DEV/approve" "$WORK/approve.json" \
    && printf 'vlan_id=%s state=%s lease=%s rules=%s\n' \
        "$(num vlan_id "$WORK/approve.json")" \
        "$(field onboarding_state "$WORK/approve.json")" \
        "$(field new_lease_ip "$WORK/approve.json")" \
        "$(num rules_applied "$WORK/approve.json")"

say "8. active vs connected vs historical"
for q in "" "?active=true" "?connected=true" "?connected=false" "?seen_since=2020-01-01T00:00:00Z"; do
    get "/devices$q" "$WORK/list.json"
    printf '  %-42s total=%s\n' "/devices$q" "$(num total "$WORK/list.json")"
done

say "9. observer health"
get /system/status "$WORK/status.json"
tr ',' '\n' < "$WORK/status.json" | grep -E 'running|stations|leases|unknown_|"error"' | head -10

say "10. the vetting still refuses bad input"
refuse() {
    printf '  %-18s: ' "$1"
    if post "$2" /devices/enroll "$WORK/refuse.json" >"$WORK/refuse.msg" 2>&1; then
        echo "FAIL accepted"
    else
        cat "$WORK/refuse.msg"
    fi
}
refuse "weak passphrase" '{"display_name":"Weak","psk":"password123"}'
refuse "short passphrase" '{"display_name":"Short","psk":"cam1"}'
refuse "duplicate mac" "{\"display_name\":\"Dup\",\"mac\":\"$MAC\"}"

say "done"
echo "The enrolled device is $DEV, now in VLAN 40. To remove it:"
echo "  wget -q -O - --method=DELETE --header=\"Cookie: sh_session=\$SESSION\" --header=\"X-CSRF-Token: \$CSRF\" $BASE/devices/$DEV"
