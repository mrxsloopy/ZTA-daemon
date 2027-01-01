#!/usr/bin/env bash
# ZTA-daemon: animated demo (blocks follow demo cheat-sheet)
# usage: ./demo.sh [delay_seconds]
set -u
cd "$(dirname "$0")/.."
[ -f lab/certs/alice.pem ] || { echo "run first: bash lab/certs/generate.sh" >&2; exit 1; }

echo '
  /$$$$$$                      /$$       /$$$$$$$$                    /$$   /$$       
 /$$__  $$                    | $$      |__  $$__/                   | $$  | $/       
| $$  \__/ /$$   /$$  /$$$$$$ | $$         | $$  /$$$$$$   /$$$$$$$ /$$$$$$|_//$$$$$$$
| $$      | $$  | $$ /$$__  $$| $$         | $$ /$$__  $$ /$$_____/|_  $$_/  /$$_____/
| $$      | $$  | $$| $$  \__/| $$         | $$| $$$$$$$$|  $$$$$$   | $$   |  $$$$$$ 
| $$    $$| $$  | $$| $$      | $$         | $$| $$_____/ \____  $$  | $$ /$$\____  $$
|  $$$$$$/|  $$$$$$/| $$      | $$         | $$|  $$$$$$$ /$$$$$$$/  |  $$$$//$$$$$$$/
 \______/  \______/ |__/      |__/         |__/ \_______/|_______/    \___/ |_______/ 
'

P=https://localhost:8443
CA=lab/certs/ca-cert.pem
CRL=lab/certs/crl.txt
EVENTS=lab/siem/events.jsonl
N=5
DELAY=${1:-3}

step() {
    echo
    echo "======== [$1] $2 ========"
    sleep "$DELAY"
}
pause() { sleep "$DELAY"; }
say() { echo; echo "# $*"; pause; }

# Backup
BAK=$(mktemp)
cp "$CRL" "$BAK"
trap 'cp "$BAK" "$CRL" 2>/dev/null; rm -f "$BAK"' EXIT

# --------------------------------------------------------
step 0 "PREPARATION & HONEYPOT"

./stop-all.sh
# doas rm -f ~/zta/logs/*.log  manually
./start-all.sh || exit 1
sleep 2

say "canary file's"

curl -s localhost:8444/
echo
curl -s -d 'u=admin&p=hunter2' localhost:8444/login
echo
curl -s localhost:8444/files/passwords.txt
echo
curl -s --path-as-is localhost:8444/../Cargo.toml
echo
cat lab/honeypot/log/honeypot.jsonl

say "revoked certificate -> 302"
curl -i -sS --cacert $CA \
  --cert lab/certs/dan-revoked.pem --key lab/certs/dan-revoked.key \
  $P/portal/wiki
echo
say "admin -> 200"
curl -i -sS --cacert $CA \
  --cert lab/certs/admin.pem --key lab/certs/admin.key \
  $P/portal/secrets
  
pause

# --------------------------------------------------------
step 1 "POLICY: who can do what (allowlist PoLP)"

say "alice -> wiki -> 200"

curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/alice.pem --key lab/certs/alice.key $P/portal/wiki

say "alice -> secrets -> 403"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/alice.pem --key lab/certs/alice.key $P/portal/secrets

say "admin -> secrets -> 200"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/admin.pem --key lab/certs/admin.key $P/portal/secrets

say "admin -> wiki -> 403"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/admin.pem --key lab/certs/admin.key $P/portal/wiki
  
pause

# --------------------------------------------------------
step 2 "BAD IDENTITY"

say "revoked certificate -> 302 (honeypot)"

curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/dan-revoked.pem --key lab/certs/dan-revoked.key $P/portal/wiki

say "where to redirect -> location: http://zta.admin-panel:8444"
curl -s -o /dev/null -D - --cacert $CA \
  --cert lab/certs/dan-revoked.pem --key lab/certs/dan-revoked.key \
  $P/portal/wiki | grep -i '^location'

say "expired certificate -> 000 (TLS error)"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/bob-expired.pem --key lab/certs/bob-expired.key $P/portal/wiki

say "no certificate -> handshake error"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA $P/portal/wiki

pause

# --------------------------------------------------------
step 3 "SESSION"

say "1. login and remember the session"

SID=$(curl -s -o /dev/null -D - --cacert $CA \
  --cert lab/certs/alice.pem --key lab/certs/alice.key \
  $P/portal/wiki | grep -i '^x-session-id' | tr -d '\r' | cut -d' ' -f2)
[ -n "$SID" ] || { echo "no session id, abort"; exit 1; }
echo "SID=${SID:0:8}..."

say "2. session alive -> 200"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/alice.pem --key lab/certs/alice.key \
  -H "X-Session-Id: $SID" $P/portal/wiki

say "3. allowlist session -> 403"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/alice.pem --key lab/certs/alice.key \
  -H "X-Session-Id: $SID" $P/portal/secrets

say "[LIMITATION] SID alice + admin cert -> 200: token bearer, binding to a TLS peer in TODO"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/admin.pem --key lab/certs/admin.key \
  -H "X-Session-Id: $SID" $P/portal/wiki

say "fake SID -> PDP 401 -> full verification -> policy -> 403"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/alice.pem --key lab/certs/alice.key \
  -H "X-Session-Id: deadbeefdeadbeef" $P/portal/secrets

say "4. the operator revokes the Alice certificate"
echo >> "$CRL"
openssl x509 -in lab/certs/alice.pem -noout -fingerprint -sha256 \
  | cut -d= -f2 | tee -a "$CRL"

say "5. the same session dies -> 302"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/alice.pem --key lab/certs/alice.key \
  -H "X-Session-Id: $SID" $P/portal/wiki

say "6. proof in the journal"
grep '"event":"check"' $EVENTS | tail -n 2

pause

# --------------------------------------------------------
step 3.1 "BROKEN CRL: fail-closed (max stale = ${N}s)"
echo 'garbage' > "$CRL"

say "immediately: the latest good set is in effect -> 200"

curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/admin.pem --key lab/certs/admin.key $P/portal/secrets

say "waiting for the trust window to close..."
sleep $((N + 1))

say "the window has expired, the daemon is alive -> 502 (PEP: authorization service error)"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/admin.pem --key lab/certs/admin.key $P/portal/secrets

say "CRL restored -> again 200"
cp "$BAK" "$CRL"
curl -s -o /dev/null -w '%{http_code}\n' --cacert $CA \
  --cert lab/certs/admin.pem --key lab/certs/admin.key $P/portal/secrets
  
pause

# ------------------------------------------------------------
step 4 "BORDERS AND ATTACKS"

say "the portal is not providing the CA key -> 404"

curl -i -s --path-as-is http://localhost:8080/../certs/ca.key

say "map_resource is cutting -> 404"
curl -s -o /dev/null -w '%{http_code}\n' --path-as-is --cacert $CA \
  --cert lab/certs/alice.pem --key lab/certs/alice.key $P/../daemon.toml

say "external CA -> TLS error"
curl -s -o /dev/null -w '%{http_code}\n' --cacert lab/certs/unknown.pem \
  --cert lab/certs/alice.pem --key lab/certs/alice.key $P/portal/wiki

say "multi-block PEM"
cargo test -p zta-daemon identity_comes_only_from_bound_cert

pause

# ------------------------------------------------------------
step 5 "AUDIT AND CORRELATION (SIEM)"
grep '"event":"check"' $EVENTS | tail -n 2

say "different request_id, same session_id"

grep -o '"session_id":"[^"]*"' $EVENTS | sort -u

cp "$BAK" "$CRL"

pause

# ------------------------------------------------------------
step 6 "FINAL: clean environment"

git diff --quiet "$CRL" && echo CLEAN
git status --short
