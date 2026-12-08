#!/usr/bin/env bash
# Monitoring and SIEM anchors on an installed server (ADR 0002, B5; docs/operations.md, 7-8). Run inside the VM as
# root by install-test.sh after the e2e checks, so the audit log has events. Read-only for Tether's data.
#   expected version: $1
set -uo pipefail
v=${1:?expected version}
failed=0
ok()  { echo "[ok]   $*"; }
bad() { echo "[FAIL] $*"; failed=$((failed + 1)); }

systemctl is-enabled -q tether-metrics.timer && ok "tether-metrics.timer enabled" || bad "tether-metrics.timer not enabled"
systemctl start tether-metrics.service || bad "tether-metrics.service failed"
p=/var/lib/tether/metrics/host.prom
if [ -s "$p" ]; then
  ok "host checks for monitoring: $(grep -c '^tether_host_check{' "$p") checks, $(grep '^tether_host_checks_failed ' "$p")"
  ! grep -q 'audit hash chain' "$p" || bad "the 5-minute self-check walks the whole audit chain"
else
  bad "$p not written"
fi

tether-admin metrics || bad "tether-admin metrics"
d=/etc/tether/monitoring
addr=$(grep '^TETHER_ADDRESS=' /etc/tether/compose.env | cut -d= -f2)
tls=(--cacert "$d/service-ca.crt")
[ ! -f "$d/client.crt" ] || tls+=(--cert "$d/client.crt" --key "$d/client.key")
m=$(curl -sS "${tls[@]}" -H "Authorization: Bearer $(cat "$d/metrics.token")" "https://$addr/v1/metrics")
for want in "tether_build_info{version=\"$v\"} 1" 'tether_audit_chain_ok 1' 'tether_audit_events_total{event_type="session.create"' \
            'tether_host_check{area="backup",check="recent backup"' 'tether_host_checks_age_seconds' 'tether_sessions_active'; do
  grep -qF "$want" <<<"$m" && ok "metrics through the front: $want" || bad "metrics: no $want"
done
code=$(curl -s -o /dev/null -w '%{http_code}' "${tls[@]}" -H "Authorization: Bearer wrong" "https://$addr/v1/metrics")
[[ $code =~ ^40[13]$ ]] && ok "metrics refused without the token ($code)" || bad "metrics without the token: $code"
if [ -f "$d/client.crt" ]; then
  code=$(curl -s -o /dev/null -w '%{http_code}' "${tls[@]}" -X POST "https://$addr/v1/auth/token")
  [ "$code" = 403 ] && ok "svc-monitoring certificate cannot sign in as a person" || bad "svc-monitoring sign-in: $code"
fi

# SIEM anchors: events pulled through the front carry their hashes; the Policy API logs the verified head.
w=$(mktemp -d)
siem=$(grep '^SIEM_TOKEN=' /etc/tether/secrets/secrets.env | cut -d= -f2-)
curl -sS "${tls[@]}" -H "Authorization: Bearer $siem" "https://$addr/v1/audit/events?limit=5000" > "$w/pulled.json"
tether-admin compose logs --no-log-prefix policy-api 2>/dev/null | grep '"tether_audit_anchor"' > "$w/anchors.jsonl"
[ -s "$w/anchors.jsonl" ] && ok "chain head in the Policy API log: $(tail -1 "$w/anchors.jsonl" | cut -c1-120)" || bad "no tether_audit_anchor line"
tether-admin audit export "$w/audit.jsonl" >/dev/null
b=(); [ ! -d /var/lib/tether/backups ] || b=(--backups /var/lib/tether/backups)
if python3 /opt/tether/current/tether-audit-verify "$w/audit.jsonl" "${b[@]}" --siem "$w/pulled.json" --siem "$w/anchors.jsonl"; then
  ok "export verifies against the SIEM anchors"
else
  bad "export does not verify against the SIEM anchors"
fi
rm -rf "$w"
echo "$failed failed (monitoring)"
exit "$failed"
