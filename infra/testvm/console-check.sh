#!/usr/bin/env bash
# Web admin console on an installed server (ADR 0002, B1; docs/operations.md, 10). Run inside the VM as root by
# install-test.sh after the monitoring check, through the people's front (the server address on 443), as a browser
# would reach it. Changes nothing but a few audit events (sign-in, and a kill switch that matches no one).
#   auth mode: $1 (mtls | oidc), test IdP URL (oidc): $2
set -uo pipefail
auth=${1:?auth mode}; idp=${2:-}
failed=0
ok()  { echo "[ok]   $*"; }
bad() { echo "[FAIL] $*"; failed=$((failed + 1)); }

addr=$(grep '^TETHER_ADDRESS=' /etc/tether/compose.env | cut -d= -f2)
base=https://$addr
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
ca=(--cacert /etc/tether/monitoring/service-ca.crt)
tls=("${ca[@]}")

if [ "$auth" = mtls ]; then
  # The administrator's own certificate, as the browser presents it: taken from browser.p12, not the PEM files.
  u=/etc/tether/pki/ca/users/admin
  [ -e "$u/cert.pem" ] || tether-admin user admin >/dev/null || bad "tether-admin user admin"
  out=$(tether-admin browser admin) && [ -s "$u/browser.p12" ] && ok "tether-admin browser admin wrote browser.p12" \
    || bad "tether-admin browser admin: $out"
  pass=$(sed -n 's/.* with the password \([^ ]*\)$/\1/p' <<<"$out")
  openssl pkcs12 -in "$u/browser.p12" -passin "pass:$pass" -nodes -out "$w/admin.pem" 2>/dev/null \
    && grep -q 'BEGIN CERTIFICATE' "$w/admin.pem" && ok "browser.p12 opens with the printed password" \
    || bad "browser.p12 does not open with the printed password"
  if openssl pkcs12 -in "$u/browser.p12" -passin pass:wrong -nodes -out /dev/null 2>/dev/null; then
    bad "browser.p12 opens with a wrong password"
  else
    ok "browser.p12 refuses a wrong password"
  fi
  tls+=(--cert "$w/admin.pem")
  code=$(curl -s -o /dev/null -w '%{http_code}' "${ca[@]}" "$base/admin/")
  [ "$code" = 000 ] && ok "no certificate: the front refuses the connection" || bad "no certificate: HTTP $code"
fi

# The page: / redirects, /admin/ serves the console under a strict CSP, its own files and fonts, nothing else.
loc=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "${tls[@]}" "$base/")
[[ $loc =~ ^30[1278]\ .*/admin/$ ]] && ok "/ redirects to /admin/ ($loc)" || bad "/: $loc"
curl -sS -D "$w/h" -o "$w/page" "${tls[@]}" "$base/admin/"
grep -q '^HTTP/[0-9.]* 200' "$w/h" && grep -q 'console.js' "$w/page" && ok "/admin/ serves the console" \
  || bad "/admin/: $(head -1 "$w/h")"
grep -qi "^content-security-policy:.*default-src 'none'" "$w/h" && grep -qi "connect-src 'self'" "$w/h" \
  && ok "strict CSP on the page" || bad "CSP: $(grep -i '^content-security-policy' "$w/h")"
for f in console.js console.css fonts.css favicon.svg; do
  code=$(curl -s -o "$w/$f" -w '%{http_code}' "${tls[@]}" "$base/admin/$f")
  [ "$code" = 200 ] && ok "/admin/$f" || bad "/admin/$f: $code"
done
font=$(grep -o 'fonts/[A-Za-z0-9._-]*\.woff2' "$w/fonts.css" | head -1)
code=$(curl -s -o /dev/null -w '%{http_code} %{content_type}' "${tls[@]}" "$base/admin/$font")
[[ $code == "200 font/woff2"* ]] && ok "fonts from the server ($font)" || bad "font $font: $code"
if grep -q 'googleapis\|gstatic\|https://' "$w/page" "$w/fonts.css" "$w/console.css"; then
  bad "the console loads something from outside"
else
  ok "nothing loaded from outside"
fi
code=$(curl -s -o /dev/null -w '%{http_code}' "${tls[@]}" --path-as-is "$base/admin/../app/main.py")
[[ $code =~ ^40[04]$ ]] && ok "no other files ($code)" || bad "/admin/../app/main.py: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "${tls[@]}" "$base/admin/main.py")
[ "$code" = 404 ] && ok "only the console's own files (main.py: 404)" || bad "/admin/main.py: $code"

cfg=$(curl -sS "${tls[@]}" "$base/v1/auth/config")
grep -q "\"mode\":\"$auth\"" <<<"$cfg" && ok "sign-in mode: $cfg" || bad "auth config: $cfg"
code=$(curl -s -o /dev/null -w '%{http_code}' "${tls[@]}" "$base/v1/admin/overview")
[ "$code" = 401 ] && ok "overview without a token: 401" || bad "overview without a token: $code"

# Sign in as the console does, then its admin screens and the kill switch through the orchestrator.
if [ "$auth" = mtls ]; then
  tok=$(curl -sS "${tls[@]}" -X POST "$base/v1/auth/token" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
else
  # The console's device sign-in end to end; the test IdP approves it at once for a person who is not an admin.
  dev=$(curl -sS "${tls[@]}" -X POST "$base/v1/auth/device/start")
  grep -q '"user_code"' <<<"$dev" && ok "device sign-in starts through the front" || bad "device start: $dev"
  dc=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["device_code"])' "$dev" 2>/dev/null)
  r=$(curl -sS "${tls[@]}" -H 'Content-Type: application/json' -d "{\"device_code\":\"$dc\"}" "$base/v1/auth/device/token")
  grep -q '"admin":false' <<<"$r" && ok "device sign-in finished: $(head -c 120 <<<"${r#*\"user_id\"}")" || bad "device token: $(head -c 300 <<<"$r")"
  ptok=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["token"])' "$r" 2>/dev/null)
  code=$(curl -s -o /dev/null -w '%{http_code}' "${tls[@]}" -H "Authorization: Bearer $ptok" "$base/v1/admin/overview")
  [ "$code" = 403 ] && ok "a person who is not an administrator: overview 403" || bad "non-admin overview: $code"
  tok=$(curl -sS "$idp/issue?email=admin@test.example")
fi
[ -n "$tok" ] && ok "administrator signed in ($auth)" || bad "no token"
H=(-H "Authorization: Bearer $tok")
me=$(curl -sS "${tls[@]}" "${H[@]}" "$base/v1/auth/whoami")
grep -q '"admin":true' <<<"$me" && ok "whoami: $me" || bad "whoami: $me"
for p in /v1/admin/overview /v1/admin/sessions "/v1/admin/audit/events?limit=5" /v1/agent/jobs \
         "/v1/admin/llm/usage?day=$(date -u +%F)"; do
  code=$(curl -s -o "$w/r" -w '%{http_code}' "${tls[@]}" "${H[@]}" "$base$p")
  [ "$code" = 200 ] && ok "$p" || bad "$p: $code $(head -c 200 "$w/r")"
done
ch=$(curl -sS "${tls[@]}" "${H[@]}" "$base/v1/admin/audit/chain")
grep -q '"ok":true' <<<"$ch" && ok "audit chain ok" || bad "audit chain: $(head -c 300 <<<"$ch")"
code=$(curl -s -o "$w/r" -w '%{http_code}' "${tls[@]}" "${H[@]}" -H 'Content-Type: application/json' -X POST \
  -d '{"user_id":"console-check-nobody","reason":"install test: kill switch route"}' "$base/v1/admin/revoke")
[ "$code" = 200 ] && ok "kill switch through the front to the orchestrator: $(head -c 200 "$w/r")" \
  || bad "kill switch: $code $(head -c 300 "$w/r")"
ev=$(curl -sS "${tls[@]}" "${H[@]}" "$base/v1/admin/audit/events?limit=20")
grep -q 'install test: kill switch route' <<<"$ev" && ok "the kill switch is in the audit log" || bad "kill switch not in the audit log"

echo "console check: $failed failed"
exit $((failed > 0))
